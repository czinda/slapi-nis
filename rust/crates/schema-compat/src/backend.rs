// SPDX-License-Identifier: GPL-2.0-or-later
//! Core schema compatibility backend — entry synthesis and search interception.
//!
//! Ported from `back-sch.c`.  The two main entry points are:
//!
//! * [`set_entry_from`] — synthesize a virtual entry from a real source entry
//!   and store it in the map cache.
//! * [`handle_pre_search`] — the `pre_search` hook that walks the map cache
//!   and injects matching virtual entries into LDAP search result streams.

use std::ffi::{CStr, CString};
use std::ptr;

use slapi_r_plugin::ffi;
use slapi_r_plugin::prelude::*;
use slapi_r_plugin::search::SearchScope;

use crate::backend_shared::SetConfig;
use crate::format::{format_get_data, format_get_data_set, FormatCtx};
use crate::map;

// ─── SLAPI_STR2ENTRY flag constants ───────────────────────────────────────────

const STR2ENTRY_REMOVEDUPVALS: i32 = 0x1;
const STR2ENTRY_ADDRDNVALS: i32 = 0x2;
const STR2ENTRY_EXPAND_OBJECTCLASSES: i32 = 0x4;
const STR2ENTRY_NOT_WELL_FORMED_LDIF: i32 = 0x400;

// ─── LDAP result codes ────────────────────────────────────────────────────────

const LDAP_SUCCESS: i32 = 0;
const LDAP_NO_SUCH_OBJECT: i32 = 32;

// ─── Synthesized entry ────────────────────────────────────────────────────────

/// A synthesized virtual entry stored as `backend_data` in the map cache.
///
/// The `raw_entry` pointer is owned by this struct and freed on drop.  All
/// access to the pointer while in the map cache is protected by the map
/// `RwLock`.
pub struct SynthEntry {
    /// Raw `Slapi_Entry *` for the synthesized virtual entry.
    raw_entry: *mut libc::c_void,
    /// Normalized DN of the source LDAP entry (the map entry ID).
    pub source_ndn: String,
}

impl SynthEntry {
    /// Return the raw `Slapi_Entry *`.
    #[must_use]
    pub fn raw_entry(&self) -> *mut libc::c_void {
        self.raw_entry
    }
}

impl Drop for SynthEntry {
    fn drop(&mut self) {
        if !self.raw_entry.is_null() {
            // SAFETY: raw_entry was produced by slapi_str2entry during synthesis
            // and is owned by this struct.
            unsafe { ffi::slapi_entry_free(self.raw_entry) };
        }
    }
}

// SAFETY: `Slapi_Entry *` access is serialised by the map `RwLock`; no two
// threads hold a write reference and a read reference simultaneously.
unsafe impl Send for SynthEntry {}
unsafe impl Sync for SynthEntry {}

// ─── RDN value hex-escaping ───────────────────────────────────────────────────

/// Hex-escape the value portion of an `"attr=val"` string.
///
/// Returns `"attr=\XX\XX..."` where every byte of `val` is encoded as `\HH`.
/// This protects special characters (`,`, `+`, `=`, `<`, `>`, etc.) in the RDN
/// value when it is used to build an LDAP DN via `slapi_rdn_new_dn`.
///
/// Mirrors the inline escaping loop in `backend_set_entry_from` from
/// `back-sch.c`.
fn hex_escape_rdn_value(rdn: &str) -> String {
    let Some(eq) = rdn.find('=') else {
        return rdn.to_owned();
    };
    let attr = &rdn[..=eq]; // "attr="
    let val = &rdn[eq + 1..]; // everything after '='
    let mut out = String::with_capacity(attr.len() + val.len() * 3);
    out.push_str(attr);
    for b in val.bytes() {
        out.push('\\');
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0').to_ascii_uppercase());
        out.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0').to_ascii_uppercase());
    }
    out
}

// ─── Entry synthesis ──────────────────────────────────────────────────────────

/// Synthesize a virtual entry from `source` using `config` and store it in
/// the map cache.
///
/// If synthesis fails at any point (missing RDN, invalid DN, etc.), any
/// previously cached entry for this source DN is removed.  This mirrors the
/// `backend_set_entry_from` function from `back-sch.c`.
///
/// # Panics
///
/// Panics if `"objectClass"` or `"extensibleObject"` cannot be converted to a
/// `CString` — both are static ASCII strings that can never contain a null byte.
#[allow(clippy::too_many_lines)]
pub fn set_entry_from(
    pb: &mut PblockRef,
    source: &EntryRef,
    config: &SetConfig,
    plugin_id: PluginIdRef,
) {
    let source_ndn = source.get_sdnref().to_dn_string();

    // ── 1. Expand the RDN format template ─────────────────────────────────

    let mut ctx = FormatCtx {
        entry: source,
        group: &config.group,
        set: &config.set,
        disallowed: "",
        restrict_subtrees: &config.restrict_subtrees,
        ignore_subtrees: &config.ignore_subtrees,
        plugin_id,
    };

    let rdn = match format_get_data(&mut ctx, &config.rdn_format) {
        Some(r) if !r.is_empty() && r.contains('=') => r,
        _ => {
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }
    };

    // ── 2. Build the synthesized entry's SDN ──────────────────────────────

    let hex_rdn = hex_escape_rdn_value(&rdn);
    let Ok(c_hex) = CString::new(hex_rdn.as_str()) else {
        map::unset_entry(&config.group, &config.set, &source_ndn);
        return;
    };

    let Ok(container) = Sdn::try_from(config.container_dn.as_str()) else {
        map::unset_entry(&config.group, &config.set, &source_ndn);
        return;
    };

    // SAFETY: all FFI calls below are to well-documented DS functions.
    // Each early-return frees any allocated DS objects before returning.
    let raw_entry = unsafe {
        let srdn = ffi::slapi_rdn_new_dn(c_hex.as_ptr());
        if srdn.is_null() {
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }
        // slapi_sdn_add_rdn takes ownership of srdn and frees it; returns sdn.
        let container_dup = ffi::slapi_sdn_dup(container.as_ptr().cast());
        let raw_sdn = ffi::slapi_sdn_add_rdn(container_dup, srdn);
        if raw_sdn.is_null()
            || ffi::slapi_sdn_get_dn(raw_sdn).is_null()
            || ffi::slapi_sdn_get_ndn(raw_sdn).is_null()
        {
            if !raw_sdn.is_null() {
                let mut s = raw_sdn;
                ffi::slapi_sdn_free(ptr::addr_of_mut!(s));
            }
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }

        let entry = ffi::slapi_entry_alloc();
        if entry.is_null() {
            let mut s = raw_sdn;
            ffi::slapi_sdn_free(ptr::addr_of_mut!(s));
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }

        ffi::slapi_entry_set_sdn(entry, raw_sdn);
        let mut s = raw_sdn;
        ffi::slapi_sdn_free(ptr::addr_of_mut!(s));

        if ffi::slapi_entry_get_dn_const(entry).is_null()
            || ffi::slapi_sdn_get_ndn(ffi::slapi_entry_get_sdn(entry)).is_null()
        {
            ffi::slapi_entry_free(entry);
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }

        entry
    };

    // ── 3. Set attributes from format templates ───────────────────────────

    let mut ctx2 = FormatCtx {
        entry: source,
        group: &config.group,
        set: &config.set,
        disallowed: "",
        restrict_subtrees: &config.restrict_subtrees,
        ignore_subtrees: &config.ignore_subtrees,
        plugin_id,
    };

    for fmt in &config.attribute_formats {
        let expanded = format_get_data_set(&mut ctx2, fmt);
        if expanded.is_empty() {
            continue;
        }
        // All items have the same attribute name; collect the values.
        let first_attr = expanded.iter().find_map(|ava| {
            let eq = ava.find('=')?;
            Some(ava[..eq].to_owned())
        });
        let Some(attr_name) = first_attr else { continue };

        let Ok(c_attr) = CString::new(attr_name.as_str()) else {
            continue;
        };

        let mut c_vals: Vec<*mut libc::c_void> = expanded
            .iter()
            .filter_map(|ava| {
                let eq = ava.find('=')?;
                let val = &ava[eq + 1..];
                if val.is_empty() {
                    return None;
                }
                CString::new(val).ok().map(|cs| {
                    // SAFETY: slapi_value_new_string copies the string.
                    unsafe { ffi::slapi_value_new_string(cs.as_ptr()) }
                })
            })
            .filter(|p| !p.is_null())
            .collect();

        if c_vals.is_empty() {
            continue;
        }
        c_vals.push(ptr::null_mut());

        // SAFETY: slapi_entry_merge_values_sv takes ownership of the values.
        unsafe {
            ffi::slapi_entry_merge_values_sv(raw_entry, c_attr.as_ptr(), c_vals.as_mut_ptr());
        }
        // DS consumed the Slapi_Value* objects; do not free them.
    }

    // ── 4. Ensure RDN values and schema compliance ─────────────────────────

    unsafe {
        if ffi::slapi_entry_rdn_values_present(raw_entry) == 0 {
            ffi::slapi_entry_add_rdn_values(raw_entry);
        }
        if ffi::slapi_entry_schema_check(pb.as_mut_ptr(), raw_entry) != 0 {
            let ec = CString::new("objectClass").expect("static");
            let ev = CString::new("extensibleObject").expect("static");
            ffi::slapi_entry_add_string(raw_entry, ec.as_ptr(), ev.as_ptr());
        }
    }

    // ── 5. LDIF round-trip to de-duplicate and expand object classes ───────

    let final_entry = unsafe {
        let mut len: i32 = 0;
        let ldif_ptr = ffi::slapi_entry2str(raw_entry, ptr::addr_of_mut!(len));
        ffi::slapi_entry_free(raw_entry); // free the pre-round-trip entry
        if ldif_ptr.is_null() {
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }
        let rebuilt = ffi::slapi_str2entry(
            ldif_ptr,
            STR2ENTRY_REMOVEDUPVALS
                | STR2ENTRY_ADDRDNVALS
                | STR2ENTRY_EXPAND_OBJECTCLASSES
                | STR2ENTRY_NOT_WELL_FORMED_LDIF,
        );
        let mut ldif_void = ldif_ptr.cast::<libc::c_void>();
        ffi::slapi_ch_free(ptr::addr_of_mut!(ldif_void));
        rebuilt
    };

    if final_entry.is_null() {
        map::unset_entry(&config.group, &config.set, &source_ndn);
        return;
    }

    // ── 6. Compute the normalized RDN (map key) and entry NDN (map value) ──

    let (nrdn, entry_ndn) = unsafe {
        let final_sdn = ffi::slapi_entry_get_sdn(final_entry);
        let srdn = ffi::slapi_rdn_new_sdn(final_sdn);
        if srdn.is_null() {
            ffi::slapi_entry_free(final_entry);
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }
        let nrdn_cptr = ffi::slapi_rdn_get_nrdn(srdn);
        let nrdn = if nrdn_cptr.is_null() {
            None
        } else {
            CStr::from_ptr(nrdn_cptr).to_str().ok().map(str::to_owned)
        };
        let mut s = srdn;
        ffi::slapi_rdn_free(ptr::addr_of_mut!(s));

        let dn_cptr = ffi::slapi_sdn_get_ndn(final_sdn);
        let entry_ndn = if dn_cptr.is_null() {
            None
        } else {
            CStr::from_ptr(dn_cptr).to_str().ok().map(str::to_owned)
        };

        (nrdn, entry_ndn)
    };

    let nrdn = match nrdn {
        Some(s) if !s.is_empty() => s,
        _ => {
            unsafe { ffi::slapi_entry_free(final_entry) };
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }
    };
    let entry_ndn = match entry_ndn {
        Some(s) if !s.is_empty() => s,
        _ => {
            unsafe { ffi::slapi_entry_free(final_entry) };
            map::unset_entry(&config.group, &config.set, &source_ndn);
            return;
        }
    };

    // ── 7. Store in the map cache ─────────────────────────────────────────

    let synth = Box::new(SynthEntry {
        raw_entry: final_entry,
        source_ndn: source_ndn.clone(),
    });

    map::set_entry(
        &config.group,
        &config.set,
        &source_ndn,
        vec![nrdn.into_bytes()],
        vec![entry_ndn.into_bytes()],
        Some(synth),
    );
}

// ─── Map population ───────────────────────────────────────────────────────────

/// Search for all source entries matching `config` and synthesize virtual
/// entries for each, populating the map cache.
///
/// Called from the startup priming thread and from config-entry add callbacks.
pub fn populate_set(pb: &mut PblockRef, config: &SetConfig, plugin_id: PluginIdRef) {
    map::set_map(
        &config.group,
        &config.set,
        false,
        None,
    );

    for base in &config.bases {
        let _ = Search::for_each(base, SearchScope::Subtree, &config.entry_filter, plugin_id, |e| {
            set_entry_from(pb, e, config, plugin_id);
        });
    }
}

// ─── Pre-search hook ─────────────────────────────────────────────────────────

/// Return `true` when the search described by `(target_sdn, scope)` might
/// include entries from `container_sdn`.
fn container_matches_search(
    container_ptr: *const libc::c_void,
    target_ptr: *const libc::c_void,
    scope_i32: i32,
) -> bool {
    // Container is in scope: it falls within (target, scope).
    let inside = unsafe { ffi::slapi_sdn_scope_test(container_ptr, target_ptr, scope_i32) != 0 };
    // Or: target is a descendant of container (subtree searches that start
    // deeper than the container root).
    let wraps = scope_i32 == 2
        && unsafe { ffi::slapi_sdn_issuffix(target_ptr, container_ptr) != 0 };
    inside || wraps
}

/// The `pre_search` hook: walk the map cache and inject matching virtual
/// entries into the client's search result stream.
///
/// Returns `Ok(())` when the search target is not in any managed container
/// (letting the backend also run), or sends all matching entries, sends a
/// final LDAP result, and returns `Err` to suppress the backend.
///
/// # Errors
///
/// Returns `Err(PluginError::GenericFailure)` after sending a final
/// `LDAP_SUCCESS` (or `LDAP_NO_SUCH_OBJECT`) result when we own the search
/// target, to suppress the backend from running.
pub fn handle_pre_search(
    pb: &mut PblockRef,
    configs: &[SetConfig],
) -> Result<(), PluginError> {
    if pb.is_internal_operation() {
        return Ok(());
    }

    let Some(target_sdn) = pb.get_target_sdn() else {
        return Ok(());
    };

    if unsafe { ffi::slapi_be_exist(target_sdn.as_ptr().cast()) } == 0 {
        return Ok(());
    }

    let scope = pb.get_search_scope().unwrap_or(SearchScope::Subtree);
    let scope_i32 = scope as i32;
    let attrsonly = pb.get_search_attrsonly();

    // Extract the raw filter pointer once; avoid borrow conflict with pb later.
    let filter_raw = unsafe { pb.get_search_filter_raw() };
    if filter_raw.is_null() {
        return Ok(());
    }

    let target_ptr = target_sdn.as_ptr().cast::<libc::c_void>();

    let mut owned_target = false;
    let mut matched_exact = false;
    let mut n_sent: u32 = 0;
    let mut closest_match: Option<String> = None;

    for config in configs {
        let Ok(container) = Sdn::try_from(config.container_dn.as_str()) else {
            continue;
        };
        let container_ptr = container.as_ptr().cast::<libc::c_void>();

        if !container_matches_search(container_ptr, target_ptr, scope_i32) {
            continue;
        }

        owned_target = true;

        // Check if the target DN exactly equals the container DN.
        if unsafe { ffi::slapi_sdn_compare(container_ptr, target_ptr) } == 0 {
            matched_exact = true;
        }

        // Maybe send the container entry itself.
        if unsafe { ffi::slapi_sdn_scope_test(container_ptr, target_ptr, scope_i32) } != 0 {
            if let Some(raw_ce) = build_container_entry(config) {
                let check_access = i32::from(config.check_access);
                if unsafe { ffi::slapi_filter_test(pb.as_mut_ptr(), raw_ce, filter_raw, check_access) } == 0 {
                    unsafe {
                        ffi::slapi_send_ldap_search_entry(
                            pb.as_mut_ptr(),
                            raw_ce,
                            ptr::null(),
                            ptr::null(),
                            i32::from(attrsonly),
                        );
                    }
                    n_sent += 1;
                }
                unsafe { ffi::slapi_entry_free(raw_ce) };
            }
        }

        // Track closest match for LDAP_NO_SUCH_OBJECT.
        if !matched_exact
            && closest_match.is_none()
            && unsafe { ffi::slapi_sdn_issuffix(target_ptr, container_ptr) } != 0
        {
            if let Some(ndn) = unsafe {
                let p = ffi::slapi_sdn_get_ndn(container_ptr);
                if p.is_null() { None } else { CStr::from_ptr(p).to_str().ok().map(str::to_owned) }
            } {
                closest_match = Some(ndn);
            }
        }

        // Walk all synthesized entries for this set.
        let check_access = i32::from(config.check_access);
        map::for_each_entry(&config.group, &config.set, |_id, bd| {
            let Some(synth) = bd.and_then(|b| b.downcast_ref::<SynthEntry>()) else {
                return true;
            };
            let raw_e = synth.raw_entry();
            let entry_sdn = unsafe { ffi::slapi_entry_get_sdn(raw_e) };

            // Scope test.
            if unsafe { ffi::slapi_sdn_scope_test(entry_sdn, target_ptr, scope_i32) } == 0 {
                return true;
            }

            // Exact match?
            if unsafe { ffi::slapi_sdn_compare(entry_sdn, target_ptr) } == 0 {
                matched_exact = true;
            }

            // Filter test.
            if unsafe { ffi::slapi_filter_test(pb.as_mut_ptr(), raw_e, filter_raw, check_access) } == 0 {
                unsafe {
                    ffi::slapi_send_ldap_search_entry(
                        pb.as_mut_ptr(),
                        raw_e,
                        ptr::null(),
                        ptr::null(),
                        i32::from(attrsonly),
                    );
                }
                n_sent += 1;
            }
            true
        });
    }

    if owned_target {
        let result_code = if matched_exact || n_sent > 0 { LDAP_SUCCESS } else { LDAP_NO_SUCH_OBJECT };
        pb.send_ldap_result(result_code, closest_match.as_deref());
        pb.set_result_code(result_code);
        return Err(PluginError::GenericFailure);
    }

    Ok(())
}

/// Build a minimal container entry for the container DN of `config`.
///
/// Returns a raw `Slapi_Entry *` the caller must free with `slapi_entry_free`,
/// or `None` on allocation failure.
fn build_container_entry(config: &SetConfig) -> Option<*mut libc::c_void> {
    let container = Sdn::try_from(config.container_dn.as_str()).ok()?;

    // SAFETY: all pointers are non-null after the null checks below.
    unsafe {
        let raw = ffi::slapi_entry_alloc();
        if raw.is_null() {
            return None;
        }
        ffi::slapi_entry_set_sdn(raw, container.as_ptr().cast());

        let ec = CString::new("objectClass").expect("static");
        let ev = CString::new("extensibleObject").expect("static");
        ffi::slapi_entry_add_string(raw, ec.as_ptr(), ev.as_ptr());

        if ffi::slapi_entry_rdn_values_present(raw) == 0 {
            ffi::slapi_entry_add_rdn_values(raw);
        }
        Some(raw)
    }
}

// ─── Post-operation update helpers ───────────────────────────────────────────

/// Called from the `post_add` hook.
///
/// Synthesizes a virtual entry and inserts it into the map cache when the
/// newly added `entry` matches a configured set.
pub fn post_add_update(
    pb: &mut PblockRef,
    entry: &EntryRef,
    configs: &[SetConfig],
    plugin_id: PluginIdRef,
) {
    for config in configs {
        if crate::backend_shared::entry_in_set(pb, entry, config) {
            set_entry_from(pb, entry, config, plugin_id);
        }
    }
}

/// Called from the `post_delete` hook.
///
/// Removes the virtual entry from the map cache when the deleted `entry`
/// matched a configured set.
pub fn post_delete_update(pb: &mut PblockRef, entry: &EntryRef, configs: &[SetConfig]) {
    let source_ndn = entry.get_sdnref().to_dn_string();
    for config in configs {
        if crate::backend_shared::entry_in_set(pb, entry, config) {
            map::unset_entry(&config.group, &config.set, &source_ndn);
        }
    }
}

/// Called from the `post_modify` hook.
///
/// `e_pre` is the entry before modification; `e_post` is the entry after.
/// Updates or removes the cached virtual entry for each matching set.
pub fn post_modify_update(
    pb: &mut PblockRef,
    e_pre: &EntryRef,
    e_post: &EntryRef,
    configs: &[SetConfig],
    plugin_id: PluginIdRef,
) {
    let source_ndn = e_post.get_sdnref().to_dn_string();
    for config in configs {
        let was_in = crate::backend_shared::entry_in_set(pb, e_pre, config);
        let now_in = crate::backend_shared::entry_in_set(pb, e_post, config);
        if now_in {
            set_entry_from(pb, e_post, config, plugin_id);
        } else if was_in {
            map::unset_entry(&config.group, &config.set, &source_ndn);
        }
    }
}

/// Called from the `post_modrdn` hook.
///
/// `e_pre` is the entry at the old DN; `e_post` is the entry at the new DN.
/// Updates the map cache for the rename.
pub fn post_modrdn_update(
    pb: &mut PblockRef,
    e_pre: &EntryRef,
    e_post: &EntryRef,
    configs: &[SetConfig],
    plugin_id: PluginIdRef,
) {
    let old_ndn = e_pre.get_sdnref().to_dn_string();
    for config in configs {
        let was_in = crate::backend_shared::entry_in_set(pb, e_pre, config);
        let now_in = crate::backend_shared::entry_in_set(pb, e_post, config);
        if was_in {
            map::unset_entry(&config.group, &config.set, &old_ndn);
        }
        if now_in {
            set_entry_from(pb, e_post, config, plugin_id);
        }
    }
}

// ─── Config-entry callbacks ───────────────────────────────────────────────────

/// Called when a new schema-compat config entry is added to the directory.
///
/// Reads the `SetConfig` from `entry` and primes the map cache for the
/// new container.
pub fn config_entry_add(pb: &mut PblockRef, entry: &EntryRef, plugin_id: PluginIdRef) {
    let groups = entry.get_attr_strings(crate::backend_shared::ATTR_GROUP);
    let containers = entry.get_attr_strings(crate::backend_shared::ATTR_CONTAINER);

    for group in &groups {
        let sets: Vec<&str> = if containers.is_empty() {
            vec![""]
        } else {
            containers.iter().map(String::as_str).collect()
        };
        for set in sets {
            if let Some(config) =
                crate::backend_shared::read_set_config(entry, group, set, plugin_id)
            {
                populate_set(pb, &config, plugin_id);
            }
        }
    }
}

/// Called when a schema-compat config entry is deleted from the directory.
///
/// Removes all map entries for the containers described by `entry`.
pub fn config_entry_delete(entry: &EntryRef, plugin_id: PluginIdRef) {
    let groups = entry.get_attr_strings(crate::backend_shared::ATTR_GROUP);
    let containers = entry.get_attr_strings(crate::backend_shared::ATTR_CONTAINER);

    for group in &groups {
        let sets: Vec<&str> = if containers.is_empty() {
            vec![""]
        } else {
            containers.iter().map(String::as_str).collect()
        };
        for set in sets {
            if let Some(config) =
                crate::backend_shared::read_set_config(entry, group, set, plugin_id)
            {
                map::clear_map(&config.group, &config.set);
                map::unset_map(&config.group, &config.set);
            }
        }
    }
}

// ─── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_escape_no_eq() {
        assert_eq!(hex_escape_rdn_value("noequalssign"), "noequalssign");
    }

    #[test]
    fn hex_escape_simple() {
        let r = hex_escape_rdn_value("uid=alice");
        // 'a'=0x61, 'l'=0x6C, 'i'=0x69, 'c'=0x63, 'e'=0x65
        assert_eq!(r, "uid=\\61\\6C\\69\\63\\65");
    }

    #[test]
    fn hex_escape_special_chars() {
        let r = hex_escape_rdn_value("cn=a,b");
        assert!(r.contains("\\2C"), "comma not escaped: {r}");
    }

    #[test]
    fn hex_escape_empty_value() {
        let r = hex_escape_rdn_value("cn=");
        assert_eq!(r, "cn=");
    }
}
