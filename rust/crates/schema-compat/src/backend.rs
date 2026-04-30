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
use slapi_r_plugin::{log_error_ext, log_error_fn};

use crate::backend_shared::{NsswitchMode, SetConfig};
use crate::format::{format_get_data, format_get_data_set, FormatCtx};
use crate::map;
use crate::nss;

// ─── SLAPI_STR2ENTRY flag constants ───────────────────────────────────────────

const STR2ENTRY_REMOVEDUPVALS: i32 = 0x01;    // SLAPI_STR2ENTRY_REMOVEDUPVALS = 1
const STR2ENTRY_ADDRDNVALS: i32 = 0x02;       // SLAPI_STR2ENTRY_ADDRDNVALS = 2
const STR2ENTRY_EXPAND_OBJECTCLASSES: i32 = 0x40; // SLAPI_STR2ENTRY_EXPAND_OBJECTCLASSES = 64
const STR2ENTRY_NOT_WELL_FORMED_LDIF: i32 = 0x80; // SLAPI_STR2ENTRY_NOT_WELL_FORMED_LDIF = 128

// ─── LDAP result codes ────────────────────────────────────────────────────────

const LDAP_SUCCESS: i32 = 0;
const LDAP_NO_SUCH_OBJECT: i32 = 32;

// ─── LDAP filter choice tags (BER tags) ──────────────────────────────────────

const LDAP_FILTER_AND: i32 = 0xa0;
const LDAP_FILTER_OR: i32 = 0xa1;
const LDAP_FILTER_EQUALITY: i32 = 0xa3;

// ─── NSS target extracted from a search filter ────────────────────────────────

/// What to look up in the NSS database when the map cache has no matching entry.
enum NssTarget {
    /// Look up the user whose login name matches the contained string.
    UserByName(String),
    /// Look up the user whose numeric UID matches the contained value.
    UserByUid(u32),
    /// Look up the group whose name matches the contained string.
    GroupByName(String),
    /// Look up the group whose numeric GID matches the contained value.
    GroupByGid(u32),
}

/// Walk an LDAP filter tree looking for the first equality assertion that
/// matches uid, uidNumber, cn, or gidNumber, constrained by `mode`.
///
/// Returns `None` if no actionable assertion is found.
///
/// # Safety
///
/// `filter` must be a valid non-null `Slapi_Filter *` for the duration of
/// this call.
unsafe fn extract_nss_target(filter: *mut libc::c_void, mode: NsswitchMode) -> Option<NssTarget> {
    if filter.is_null() {
        return None;
    }

    let choice = ffi::slapi_filter_get_choice(filter.cast_const());

    if choice == LDAP_FILTER_AND || choice == LDAP_FILTER_OR {
        let mut sub = ffi::slapi_filter_list_first(filter);
        while !sub.is_null() {
            if let Some(hit) = extract_nss_target(sub, mode) {
                return Some(hit);
            }
            sub = ffi::slapi_filter_list_next(filter, sub);
        }
        return None;
    }

    if choice != LDAP_FILTER_EQUALITY {
        return None;
    }

    let mut attr_type_ptr: *mut libc::c_char = ptr::null_mut();
    let mut bval_ptr: *mut libc::c_void = ptr::null_mut();
    let rc = ffi::slapi_filter_get_ava(filter, &mut attr_type_ptr, &mut bval_ptr);
    if rc != 0 || attr_type_ptr.is_null() || bval_ptr.is_null() {
        return None;
    }

    let attr = CStr::from_ptr(attr_type_ptr).to_str().ok()?;
    let bv = slapi_r_plugin::ber::BerValRef::new(bval_ptr.cast_const());
    let value = bv.to_utf8_string()?;

    match mode {
        NsswitchMode::User => {
            if attr.eq_ignore_ascii_case("uid") {
                return Some(NssTarget::UserByName(value));
            }
            if attr.eq_ignore_ascii_case("uidNumber") {
                let uid: u32 = value.parse().ok()?;
                return Some(NssTarget::UserByUid(uid));
            }
        }
        NsswitchMode::Group => {
            if attr.eq_ignore_ascii_case("cn") {
                return Some(NssTarget::GroupByName(value));
            }
            if attr.eq_ignore_ascii_case("gidNumber") {
                let gid: u32 = value.parse().ok()?;
                return Some(NssTarget::GroupByGid(gid));
            }
        }
        NsswitchMode::None => {}
    }

    None
}

/// Walk an LDAP filter looking for the first equality assertion suitable for
/// an O(1) nrdn map lookup.  Descends into AND subfilters (all must match, so
/// the equality assertion still narrows the candidate to one entry) but NOT into
/// OR (which can match multiple entries, requiring the full O(n) scan).
///
/// Returns `(attr_lowercase, value)`, or `None` when the filter has no usable
/// equality assertion.
///
/// # Safety
///
/// `filter` must be a valid non-null `Slapi_Filter *` for the duration of
/// this call.
unsafe fn extract_equality(filter: *mut libc::c_void) -> Option<(String, String)> {
    if filter.is_null() {
        return None;
    }
    let choice = ffi::slapi_filter_get_choice(filter.cast_const());
    if choice == LDAP_FILTER_AND {
        // RFC 2307 NSS filters look like (&(objectClass=posixAccount)(uid=X)).
        // objectClass is never a map nrdn key, so extracting it as the equality
        // assertion would form a nrdn_candidate that always misses key_trees[0].
        // Skip objectClass sub-filters and prefer the identifying attribute (uid,
        // cn, uidNumber, …).  If the AND contains only objectClass equalities,
        // return None so the caller falls through to the full entry scan.
        let mut sub = ffi::slapi_filter_list_first(filter);
        while !sub.is_null() {
            if let Some(hit) = extract_equality(sub) {
                if hit.0 != "objectclass" {
                    return Some(hit);
                }
            }
            sub = ffi::slapi_filter_list_next(filter, sub);
        }
        return None;
    }
    if choice != LDAP_FILTER_EQUALITY {
        return None;
    }
    let mut attr_type_ptr: *mut libc::c_char = ptr::null_mut();
    let mut bval_ptr: *mut libc::c_void = ptr::null_mut();
    let rc = ffi::slapi_filter_get_ava(filter, &mut attr_type_ptr, &mut bval_ptr);
    if rc != 0 || attr_type_ptr.is_null() || bval_ptr.is_null() {
        return None;
    }
    let attr = CStr::from_ptr(attr_type_ptr).to_str().ok()?;
    let bv = slapi_r_plugin::ber::BerValRef::new(bval_ptr.cast_const());
    let value = bv.to_utf8_string()?;
    Some((attr.to_ascii_lowercase(), value.to_ascii_lowercase()))
}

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
    /// `true` when this entry was synthesized from NSS (not from a real LDAP
    /// source entry).  Used by the bind hook to select PAM authentication.
    pub is_nss: bool,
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

// SAFETY: `SynthEntry` is stored in the map cache behind a `RwLock`.  Multiple
// reader threads may hold the read lock simultaneously and read `raw_entry`, but
// they must not pass the raw pointer to any FFI function that mutates the entry
// (e.g. slapi_filter_test for virtual-attribute caching). Callers must duplicate
// the entry via `slapi_entry_dup` before calling such FFI functions.
unsafe impl Send for SynthEntry {}
unsafe impl Sync for SynthEntry {}

// ─── RDN value hex-escaping ───────────────────────────────────────────────────

/// Escape the value portion of an `"attr=val"` RDN string for use with 389-ds
/// DN APIs.
///
/// Only characters that LDAP (RFC 4514) requires to be escaped in attribute
/// values are hex-encoded (`\XX`).  Printable ASCII that is legal unescaped is
/// left as-is, so `slapi_sdn_get_dn()` returns a human-readable DN
/// (e.g. `cn=Tim User,...`) rather than `cn=Tim\20User,...`.
///
/// Characters that must always be escaped: NUL, `\`, `"`, `+`, `,`, `;`,
/// `<`, `>`, `=`.  A leading `#` and leading/trailing spaces are also
/// hex-encoded; internal spaces are NOT (they are valid un-escaped in LDAP v3).
fn hex_escape_rdn_value(rdn: &str) -> String {
    let Some(eq) = rdn.find('=') else {
        return rdn.to_owned();
    };
    let attr = &rdn[..=eq]; // "attr="
    let val = &rdn[eq + 1..]; // everything after '='
    let bytes = val.as_bytes();
    let mut out = String::with_capacity(attr.len() + val.len() + 16);
    out.push_str(attr);

    let hex = |out: &mut String, b: u8| {
        out.push('\\');
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0').to_ascii_uppercase());
        out.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0').to_ascii_uppercase());
    };

    for (i, &b) in bytes.iter().enumerate() {
        let must_escape = matches!(b, 0x00 | b'\\' | b'"' | b'+' | b',' | b';' | b'<' | b'>' | b'=');
        // Leading '#' and leading/trailing space must be escaped.
        let positional_escape = (b == b'#' && i == 0)
            || (b == b' ' && (i == 0 || i == bytes.len() - 1));
        if must_escape || positional_escape {
            hex(&mut out, b);
        } else {
            out.push(b as char);
        }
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
        bases: &config.bases,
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
        let container_dup = ffi::slapi_sdn_dup(container.as_ptr().cast());
        let raw_sdn = ffi::slapi_sdn_add_rdn(container_dup, srdn);
        // slapi_sdn_add_rdn borrows srdn; caller must free it.
        let mut srdn_mut = srdn;
        ffi::slapi_rdn_free(ptr::addr_of_mut!(srdn_mut));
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
        bases: &config.bases,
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

        // SAFETY: slapi_entry_merge_values_sv copies values; caller must free them.
        unsafe {
            ffi::slapi_entry_merge_values_sv(raw_entry, c_attr.as_ptr(), c_vals.as_mut_ptr());
            for val_ptr in &mut c_vals {
                if !val_ptr.is_null() {
                    ffi::slapi_value_free(ptr::addr_of_mut!(*val_ptr));
                }
            }
        }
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
        is_nss: false,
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
/// Populate (or re-populate) the compat map for `config`.
///
/// Returns the total number of source entries processed.  A return value of 0
/// means the source subtree was empty at the time of the scan (the DB may not
/// yet be loaded when called from `start()`), and a background re-prime may be
/// needed.  A non-zero return value means the DB was pre-populated (e.g. via
/// ldif2db) and no background re-prime is required.
pub fn populate_set(pb: &mut PblockRef, config: &SetConfig, plugin_id: PluginIdRef) -> usize {
    map::set_map(
        &config.group,
        &config.set,
        false,
        None,
    );

    let mut count = 0usize;
    for base in &config.bases {
        if let Err(e) = Search::for_each(base, SearchScope::Subtree, &config.entry_filter, plugin_id, |entry| {
            set_entry_from(pb, entry, config, plugin_id);
            count += 1;
        }) {
            log_error_fn!(ErrorLevel::Error, "populate_set",
                "search failed base={} filter={}: {:?}",
                base.to_dn_string(), config.entry_filter, e);
        }
    }
    count
}

// ─── Pre-search hook ─────────────────────────────────────────────────────────

/// Mirrors `backend_should_descend` from `back-sch.c`.
///
/// Returns `true` when a search whose base is `target_ptr` and scope is
/// `scope_i32` should descend into the children of `this_ptr`.
fn backend_should_descend(
    this_ptr: *const libc::c_void,
    target_ptr: *const libc::c_void,
    scope_i32: i32,
) -> bool {
    match scope_i32 {
        // BASE: target must be a strict descendant of this_ptr (not the same entry).
        0 => unsafe {
            ffi::slapi_sdn_issuffix(target_ptr, this_ptr) != 0
                && ffi::slapi_sdn_compare(target_ptr, this_ptr) != 0
        },
        // ONE: target must be a descendant of (or equal to) this_ptr.
        1 => unsafe { ffi::slapi_sdn_issuffix(target_ptr, this_ptr) != 0 },
        // SUB: target is a descendant of this_ptr, or this_ptr is a descendant of target.
        2 => unsafe {
            ffi::slapi_sdn_issuffix(target_ptr, this_ptr) != 0
                || ffi::slapi_sdn_issuffix(this_ptr, target_ptr) != 0
        },
        _ => false,
    }
}

/// Extract the normalized DN string from a raw `Slapi_DN *`.
unsafe fn ndn_from_sdn(sdn: *const libc::c_void) -> Option<String> {
    let p = ffi::slapi_sdn_get_ndn(sdn);
    if p.is_null() {
        None
    } else {
        CStr::from_ptr(p).to_str().ok().map(str::to_owned)
    }
}

/// The `pre_search` hook: walk the map cache and inject matching virtual
/// entries into the client's search result stream.
///
/// When the search target is within the compat namespace (target is at or
/// below the group DN), the plugin owns the search: it sends all matching
/// virtual entries, sends a final LDAP result via the internal
/// `send_ldap_result`, and returns `Err` to suppress the backend.
///
/// When the target is above the compat namespace (e.g. a subtree search
/// from the suffix), the plugin injects virtual entries that fall in scope
/// but returns `Ok(())` so the real backend also runs.
///
/// Mirrors `backend_search_group_cb` / `backend_search_set_cb` /
/// `backend_search_entry_cb` from `back-sch.c`.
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

    let be_exists = unsafe { ffi::slapi_be_exist(target_sdn.as_ptr().cast()) };
    if be_exists == 0 {
        return Ok(());
    }

    let scope = pb.get_search_scope().unwrap_or(SearchScope::Subtree);
    let scope_i32 = scope as i32;
    let attrsonly = pb.get_search_attrsonly();
    // SLAPI_SEARCH_ATTRS (116): attribute projection list from the client.
    // Passing NULL returns all attributes; passing the client list enables
    // projection, matching back-sch.c cbdata->attrs handling.
    let attrs_raw = unsafe { pb.get_search_attrs_raw() };

    // Extract the raw filter pointer once; avoids borrow conflict with pb later.
    let filter_raw = unsafe { pb.get_search_filter_raw() };
    if filter_raw.is_null() {
        return Ok(());
    }

    let target_ptr = target_sdn.as_ptr().cast::<libc::c_void>();

    // `owned_target`: plugin sends its own LDAP result and suppresses the backend.
    // Set when the target DN is within a group's subtree (back-sch.c:1484).
    let mut owned_target = false;
    // `matched_exact`: the target DN was found among our virtual entries.
    let mut matched_exact = false;
    let mut n_sent: u32 = 0;
    // `closest_match`: deepest ancestor DN found, for LDAP_NO_SUCH_OBJECT.
    let mut closest_match: Option<String> = None;
    // Track groups already processed to avoid duplicate group entries when
    // multiple configs share the same group parent.
    let mut sent_groups: Vec<String> = Vec::new();

    for config in configs {
        let Ok(group_sdn) = Sdn::try_from(config.group.as_str()) else {
            continue;
        };
        let group_ptr = group_sdn.as_ptr().cast::<libc::c_void>();

        // The plugin owns the search only when the target is within the group's
        // subtree — mirrors back-sch.c:1484: slapi_sdn_scope_test(target, group, SUB).
        if unsafe { ffi::slapi_sdn_scope_test(target_ptr, group_ptr, 2) } != 0 {
            owned_target = true;
        }

        // Unconditional exact-match check for the group (back-sch.c:1462).
        if unsafe { ffi::slapi_sdn_compare(group_ptr, target_ptr) } == 0 {
            matched_exact = true;
        }

        // Send the group entry at most once per group.
        if !sent_groups.contains(&config.group) {
            sent_groups.push(config.group.clone());
            if unsafe { ffi::slapi_sdn_scope_test(group_ptr, target_ptr, scope_i32) } != 0 {
                if let Some(raw_ge) = build_group_entry(config) {
                    let check_access = i32::from(config.check_access);
                    if unsafe {
                        ffi::slapi_filter_test(pb.as_mut_ptr(), raw_ge, filter_raw, check_access)
                    } == 0
                    {
                        unsafe {
                            ffi::slapi_send_ldap_search_entry(
                                pb.as_mut_ptr(),
                                raw_ge,
                                ptr::null(),
                                attrs_raw.cast(),
                                i32::from(attrsonly),
                            );
                        }
                        n_sent += 1;
                    }
                    unsafe { ffi::slapi_entry_free(raw_ge) };
                }
            }
        }

        // Descend into this group's container?  (back-sch.c:1467)
        if !backend_should_descend(group_ptr, target_ptr, scope_i32) {
            if !matched_exact
                && closest_match.is_none()
                && unsafe { ffi::slapi_sdn_issuffix(target_ptr, group_ptr) } != 0
            {
                closest_match = unsafe { ndn_from_sdn(group_ptr) };
            }
            continue;
        }

        let Ok(container_sdn) = Sdn::try_from(config.container_dn.as_str()) else {
            if !matched_exact
                && closest_match.is_none()
                && unsafe { ffi::slapi_sdn_issuffix(target_ptr, group_ptr) } != 0
            {
                closest_match = unsafe { ndn_from_sdn(group_ptr) };
            }
            continue;
        };
        let container_ptr = container_sdn.as_ptr().cast::<libc::c_void>();

        // Unconditional exact-match check for the container (back-sch.c:1291).
        if unsafe { ffi::slapi_sdn_compare(container_ptr, target_ptr) } == 0 {
            matched_exact = true;
        }

        // Send the container entry if it falls within search scope (back-sch.c:1246).
        if unsafe { ffi::slapi_sdn_scope_test(container_ptr, target_ptr, scope_i32) } != 0 {
            if let Some(raw_ce) = build_container_entry(config) {
                let check_access = i32::from(config.check_access);
                if unsafe {
                    ffi::slapi_filter_test(pb.as_mut_ptr(), raw_ce, filter_raw, check_access)
                } == 0
                {
                    unsafe {
                        ffi::slapi_send_ldap_search_entry(
                            pb.as_mut_ptr(),
                            raw_ce,
                            ptr::null(),
                            attrs_raw.cast(),
                            i32::from(attrsonly),
                        );
                    }
                    n_sent += 1;
                }
                unsafe { ffi::slapi_entry_free(raw_ce) };
            }
        }

        // Descend into the entries of this container?  (back-sch.c:1297)
        if !backend_should_descend(container_ptr, target_ptr, scope_i32) {
            if !matched_exact
                && closest_match.is_none()
                && unsafe { ffi::slapi_sdn_issuffix(target_ptr, container_ptr) } != 0
            {
                closest_match = unsafe { ndn_from_sdn(container_ptr) };
            }
            if !matched_exact
                && closest_match.is_none()
                && unsafe { ffi::slapi_sdn_issuffix(target_ptr, group_ptr) } != 0
            {
                closest_match = unsafe { ndn_from_sdn(group_ptr) };
            }
            continue;
        }

        // Walk synthesized entries for this set (back-sch.c:1300).
        let check_access = i32::from(config.check_access);
        let n_sent_before_set = n_sent;

        // Fast path: if the filter contains an equality assertion that maps
        // directly onto the nrdn key stored in key_trees[0], skip the O(n)
        // full scan and look up the single candidate entry in O(1).
        //
        // We only do this for equality and AND(equality) filters — OR filters
        // can match multiple entries and must fall through to for_each_entry.
        //
        // The filter_test below still validates the full filter, so there are
        // no false positives even when the equality attribute is not the RDN
        // attribute (those lookups simply miss, and we fall back to the scan).
        let mut fast_path_taken = false;
        // Set to true when we attempted an equality fast-path lookup and the key
        // was definitively absent from the map.  Used below to skip the O(N)
        // for_each_entry scan for NSS compat trees: the NSS path handles the miss
        // correctly regardless of whether cached entries exist, so the full scan
        // would waste time and hold the map read-lock longer than necessary.
        let mut eq_key_absent = false;
        if let Some((attr_lc, val)) = unsafe { extract_equality(filter_raw) } {
            let nrdn_candidate = format!("{}={}", attr_lc, val);
            // Run the closure under the map read-lock; slapi_entry_dup is called
            // inside to obtain an owned copy before the lock is released.
            let lookup = map::with_entry_by_key0(
                &config.group,
                &config.set,
                nrdn_candidate.as_bytes(),
                |bd| {
                    let synth = bd.and_then(|b| b.downcast_ref::<SynthEntry>())?;
                    let raw_e = synth.raw_entry();
                    let entry_sdn = unsafe { ffi::slapi_entry_get_sdn(raw_e) };
                    let is_exact =
                        unsafe { ffi::slapi_sdn_compare(entry_sdn, target_ptr) } == 0;
                    let in_scope =
                        unsafe { ffi::slapi_sdn_scope_test(entry_sdn, target_ptr, scope_i32) }
                            != 0;
                    let (entry_copy, ndn_for_closest) = if in_scope {
                        (unsafe { ffi::slapi_entry_dup(raw_e.cast_const()) }, None)
                    } else {
                        let ndn = if unsafe {
                            ffi::slapi_sdn_issuffix(target_ptr, entry_sdn)
                        } != 0
                        {
                            unsafe { ndn_from_sdn(entry_sdn) }
                        } else {
                            None
                        };
                        (ptr::null_mut(), ndn)
                    };
                    Some((entry_copy, is_exact, in_scope, ndn_for_closest))
                },
            );
            match lookup {
                None => {
                    // Key definitively absent from map — no cached entry has this nrdn.
                    eq_key_absent = true;
                }
                Some(None) => {
                    // Key present but backend_data downcast failed; fall through to scan.
                }
                Some(Some((entry_copy, is_exact, in_scope, ndn_for_closest))) => {
                    fast_path_taken = true;
                    if is_exact {
                        matched_exact = true;
                    }
                    if in_scope {
                        if !entry_copy.is_null() {
                            if unsafe {
                                ffi::slapi_filter_test(
                                    pb.as_mut_ptr(),
                                    entry_copy,
                                    filter_raw,
                                    check_access,
                                )
                            } == 0
                            {
                                unsafe {
                                    ffi::slapi_send_ldap_search_entry(
                                        pb.as_mut_ptr(),
                                        entry_copy,
                                        ptr::null(),
                                        attrs_raw.cast(),
                                        i32::from(attrsonly),
                                    );
                                }
                                n_sent += 1;
                            }
                            unsafe { ffi::slapi_entry_free(entry_copy) };
                        }
                    } else if !matched_exact && closest_match.is_none() {
                        closest_match = ndn_for_closest;
                    }
                }
            }
        }

        // Skip the full O(N) scan when:
        //   - the fast path already handled the request, OR
        //   - we tried an equality fast-path, confirmed the key is absent, AND this
        //     is an NSS compat tree — the NSS fallback below handles all lookup types
        //     (by uid name, uid number, etc.) so the scan cannot produce a better result.
        //     For non-NSS trees we still scan, since the filter may match on a non-key-0
        //     attribute that would not appear in key_trees[0].
        if !fast_path_taken && !(eq_key_absent && config.nsswitch != NsswitchMode::None) {
            map::for_each_entry(&config.group, &config.set, |_id, bd| {
                let Some(synth) = bd.and_then(|b| b.downcast_ref::<SynthEntry>()) else {
                    return true;
                };
                let raw_e = synth.raw_entry();
                let entry_sdn = unsafe { ffi::slapi_entry_get_sdn(raw_e) };

                // Unconditional exact-match check (back-sch.c:1163).
                if unsafe { ffi::slapi_sdn_compare(entry_sdn, target_ptr) } == 0 {
                    matched_exact = true;
                }

                // Scope test; if out of scope, update closest_match when target
                // is below this entry (back-sch.c:1168-1176, always overwrites).
                if unsafe { ffi::slapi_sdn_scope_test(entry_sdn, target_ptr, scope_i32) } == 0 {
                    if !matched_exact
                        && unsafe { ffi::slapi_sdn_issuffix(target_ptr, entry_sdn) } != 0
                    {
                        closest_match = unsafe { ndn_from_sdn(entry_sdn) };
                    }
                    return true;
                }

                // Duplicate before filter test and send: slapi_filter_test may cache
                // virtual attributes into the entry struct, which would be a data race
                // if multiple reader threads share the same SynthEntry raw pointer.
                let entry_copy = unsafe { ffi::slapi_entry_dup(raw_e.cast_const()) };
                if entry_copy.is_null() {
                    return true;
                }
                if unsafe {
                    ffi::slapi_filter_test(pb.as_mut_ptr(), entry_copy, filter_raw, check_access)
                } == 0
                {
                    unsafe {
                        ffi::slapi_send_ldap_search_entry(
                            pb.as_mut_ptr(),
                            entry_copy,
                            ptr::null(),
                            attrs_raw.cast(),
                            i32::from(attrsonly),
                        );
                    }
                    n_sent += 1;
                }
                unsafe { ffi::slapi_entry_free(entry_copy) };
                true
            });
        }

        // When no map-cache entries matched and the config uses NSSwitch,
        // analyze the filter for a uid/uidNumber/cn/gidNumber equality assertion
        // and fall back to a live NSS lookup (back-sch-nss.c:backend_search_nsswitch).
        if n_sent == n_sent_before_set && config.nsswitch != NsswitchMode::None {
            let nss_target = unsafe { extract_nss_target(filter_raw, config.nsswitch) };
            if let Some(t) = nss_target {
                let min_id = config.nsswitch_min_id;
                let raw_nss_entry = match t {
                    NssTarget::UserByName(ref name) => {
                        nss::lookup_user(name, false, &config.container_dn, min_id)
                    }
                    NssTarget::UserByUid(uid) => {
                        nss::lookup_user(&uid.to_string(), true, &config.container_dn, min_id)
                    }
                    NssTarget::GroupByName(ref name) => {
                        nss::lookup_group(name, false, &config.container_dn, min_id)
                    }
                    NssTarget::GroupByGid(gid) => {
                        nss::lookup_group(&gid.to_string(), true, &config.container_dn, min_id)
                    }
                };
                if let Some(raw_e) = raw_nss_entry {
                    // Cache a duplicate of this NSS entry so it survives past
                    // the next wrapper-file clear (back-sch-nss.c caching semantics).
                    // The original raw_e is sent and then freed; the duplicate
                    // goes into the map as a SynthEntry with is_nss=true.
                    let (nrdn_opt, entry_ndn_opt) = unsafe {
                        let sdn = ffi::slapi_entry_get_sdn(raw_e);
                        let srdn = ffi::slapi_rdn_new_sdn(sdn);
                        let nrdn = if srdn.is_null() {
                            None
                        } else {
                            let p = ffi::slapi_rdn_get_nrdn(srdn);
                            let r = if p.is_null() {
                                None
                            } else {
                                CStr::from_ptr(p).to_str().ok().map(str::to_owned)
                            };
                            let mut s = srdn;
                            ffi::slapi_rdn_free(ptr::addr_of_mut!(s));
                            r
                        };
                        let ndn_p = ffi::slapi_sdn_get_ndn(ffi::slapi_entry_get_sdn(raw_e));
                        let entry_ndn = if ndn_p.is_null() {
                            None
                        } else {
                            CStr::from_ptr(ndn_p).to_str().ok().map(str::to_owned)
                        };
                        (nrdn, entry_ndn)
                    };

                    if let (Some(nrdn), Some(ref entry_ndn)) = (nrdn_opt, entry_ndn_opt) {
                        let cache_e = unsafe { ffi::slapi_entry_dup(raw_e.cast_const()) };
                        if !cache_e.is_null() {
                            let synth = Box::new(SynthEntry {
                                raw_entry: cache_e,
                                source_ndn: entry_ndn.clone(),
                                is_nss: true,
                            });
                            map::set_entry(
                                &config.group,
                                &config.set,
                                entry_ndn,
                                vec![nrdn.into_bytes()],
                                vec![entry_ndn.clone().into_bytes()],
                                Some(synth),
                            );
                        }
                    }

                    // Send and free the original entry.
                    let entry_sdn = unsafe { ffi::slapi_entry_get_sdn(raw_e) };
                    if unsafe { ffi::slapi_sdn_compare(entry_sdn, target_ptr) } == 0 {
                        matched_exact = true;
                    }
                    if unsafe {
                        ffi::slapi_sdn_scope_test(entry_sdn, target_ptr, scope_i32)
                    } != 0
                        && unsafe {
                            ffi::slapi_filter_test(
                                pb.as_mut_ptr(),
                                raw_e,
                                filter_raw,
                                check_access,
                            )
                        } == 0
                    {
                        unsafe {
                            ffi::slapi_send_ldap_search_entry(
                                pb.as_mut_ptr(),
                                raw_e,
                                ptr::null(),
                                attrs_raw.cast(),
                                i32::from(attrsonly),
                            );
                        }
                        n_sent += 1;
                    }
                    unsafe { ffi::slapi_entry_free(raw_e) };
                }
            }
        }

        // After entries: record container as closest match if not yet set (back-sch.c:1318).
        if !matched_exact
            && closest_match.is_none()
            && unsafe { ffi::slapi_sdn_issuffix(target_ptr, container_ptr) } != 0
        {
            closest_match = unsafe { ndn_from_sdn(container_ptr) };
        }
        // After container: record group as closest match if not yet set (back-sch.c:1476).
        if !matched_exact
            && closest_match.is_none()
            && unsafe { ffi::slapi_sdn_issuffix(target_ptr, group_ptr) } != 0
        {
            closest_match = unsafe { ndn_from_sdn(group_ptr) };
        }
    }

    if owned_target {
        // When matched or entries returned, clear closest_match (back-sch.c:1891-1893).
        if matched_exact || n_sent > 0 {
            closest_match = None;
        }
        let result_code = if matched_exact || n_sent > 0 { LDAP_SUCCESS } else { LDAP_NO_SUCH_OBJECT };
        // Use the internal send_ldap_result() rather than slapi_send_ldap_result().
        // The public API stores the result and relies on the backend to flush it;
        // since we return -1 to suppress the backend the stored result would never
        // be sent.  The internal function sends directly to the wire (back-sch.c:1907-1919).
        let matched_c = closest_match.as_deref().and_then(|s| CString::new(s).ok());
        let matched_ptr = matched_c.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        pb.set_result_code(result_code);
        unsafe {
            ffi::send_ldap_result(
                pb.as_mut_ptr(),
                result_code,
                matched_ptr,
                ptr::null(),
                n_sent as i32,
                ptr::null(),
            );
        }
        return Err(PluginError::GenericFailure);
    }

    Ok(())
}

/// Build a minimal entry for the GROUP DN of `config` (e.g. `cn=compat,...`).
///
/// The group entry is a virtual namespace parent that the plugin synthesizes
/// so that LDAP subtree searches rooted at the group DN include the group
/// itself.  It has objectClass `extensibleObject` plus RDN attributes.
///
/// Returns a raw `Slapi_Entry *` the caller must free with `slapi_entry_free`,
/// or `None` on allocation failure.
fn build_group_entry(config: &SetConfig) -> Option<*mut libc::c_void> {
    let group = Sdn::try_from(config.group.as_str()).ok()?;

    // SAFETY: all pointers are non-null after the null checks below.
    unsafe {
        let raw = ffi::slapi_entry_alloc();
        if raw.is_null() {
            return None;
        }
        ffi::slapi_entry_set_sdn(raw, group.as_ptr().cast());

        let ec = CString::new("objectClass").expect("static");
        let ev = CString::new("extensibleObject").expect("static");
        ffi::slapi_entry_add_string(raw, ec.as_ptr(), ev.as_ptr());

        if ffi::slapi_entry_rdn_values_present(raw) == 0 {
            ffi::slapi_entry_add_rdn_values(raw);
        }
        Some(raw)
    }
}

/// Build a minimal container entry for the container DN of `config`
/// (e.g. `cn=users,cn=compat,...`).
///
/// The container entry is a virtual namespace node that the plugin synthesizes
/// so that LDAP subtree searches rooted at or above the container DN can
/// enumerate it.  It has objectClass `extensibleObject` plus RDN attributes.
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
/// Return `true` if none of the attributes listed in `rel_attrs` changed value
/// between `e_pre` and `e_post`.
///
/// Used by the `skip_uninteresting_updates` fast path: when the modification
/// only touches attributes that the compat formula does not reference, the
/// synthesised entry content is identical before and after the modify, so no
/// map update is needed.
fn no_rel_attr_changed(e_pre: &EntryRef, e_post: &EntryRef, rel_attrs: &[String]) -> bool {
    rel_attrs.iter().all(|attr| {
        e_pre.get_attr_strings(attr.as_str()) == e_post.get_attr_strings(attr.as_str())
    })
}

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
        // Fast path: if was_in and no relevant attribute changed, skip without
        // calling entry_in_set a second time.  The filter-relevant attributes
        // (objectClass, etc.) are not in rel_attrs for typical configs, so
        // if no rel_attr changed, was_in == now_in.
        if config.skip_uninteresting_updates
            && was_in
            && no_rel_attr_changed(e_pre, e_post, &config.rel_attrs)
        {
            continue;
        }
        let now_in = crate::backend_shared::entry_in_set(pb, e_post, config);
        if now_in {
            set_entry_from(pb, e_post, config, plugin_id);
        } else if was_in {
            map::unset_entry(&config.group, &config.set, &source_ndn);
        }
    }
    // Re-synthesize source entries that reference the modified entry.
    // Called unconditionally (matching C plugin back-shr.c): even when the
    // modified entry IS a source entry, other source entries that reference it
    // via deref* need to be updated.  The skip_uninteresting_updates guard
    // inside update_references prevents spurious work.
    update_references(pb, e_pre, e_post, configs, plugin_id);
    // Always check inref_attrs: the modified entry may be a source entry for
    // one config while simultaneously holding back-references (via %referred
    // attrs like memberOf) for another config's source entries.
    update_inref_entries(pb, e_post, configs, plugin_id);
}

/// Re-synthesize source entries that may reference `modified_entry`.
///
/// For configs with non-empty `ref_attrs` we first try a targeted search:
/// find source entries that directly hold the modified entry's DN in one of
/// the `ref_attrs` attributes.  This handles the common single-hop case.
///
/// If no direct reference is found, fall back to a full `populate_set`.  This
/// catches indirect dependencies (e.g. an intermediate group in a multi-hop
/// `deref_r` chain) without needing to reconstruct the deref graph.
///
/// `e_pre` and `e_post` are the pre- and post-modification snapshots of the
/// entry being modified.  They are used by the `skip_uninteresting_updates`
/// guard: if none of the config's `rel_attrs` changed between them, the result
/// of the format expansion for any referencing source entry is identical before
/// and after the modify, so no re-synthesis is needed.
fn update_references(
    pb: &mut PblockRef,
    e_pre: &EntryRef,
    modified_entry: &EntryRef,
    configs: &[SetConfig],
    plugin_id: PluginIdRef,
) {
    let modified_dn = modified_entry.get_sdnref().to_ndn_string();
    let escaped_dn = crate::format::escape_for_filter(&modified_dn);

    for config in configs {
        if config.ref_attrs.is_empty() {
            continue;
        }

        // Skip-uninteresting-updates: if none of the attributes used in the
        // compat formula changed on the modified entry, referencing source
        // entries will produce the same synthetic values as before, so skip.
        if config.skip_uninteresting_updates
            && no_rel_attr_changed(e_pre, modified_entry, &config.rel_attrs)
        {
            continue;
        }

        // Targeted search: source entries directly referencing the modified DN.
        let mut ref_parts = String::new();
        for attr in &config.ref_attrs {
            ref_parts.push_str(&format!("({}={})", attr, escaped_dn));
        }
        let filter = if config.ref_attrs.len() == 1 {
            format!("(&{}{})", config.entry_filter, ref_parts)
        } else {
            format!("(&{}(|{}))", config.entry_filter, ref_parts)
        };

        let mut found_direct = false;
        for base in &config.bases {
            if let Err(e) = slapi_r_plugin::search::Search::for_each(
                base,
                slapi_r_plugin::search::SearchScope::Subtree,
                &filter,
                plugin_id,
                |entry| {
                    found_direct = true;
                    set_entry_from(pb, entry, config, plugin_id);
                },
            ) {
                log_error_fn!(ErrorLevel::Error, "update_ref_entries",
                    "search failed base={} filter={}: {:?}", base.to_dn_string(), filter, e);
            }
        }

        // Fallback: if no source entry directly references the modified DN, the
        // modification may have affected an intermediate entry in a multi-hop
        // deref_r chain.  Re-populate the entire set to catch such indirect
        // dependencies.  This is always correct (populate_set is idempotent);
        // the direct-reference search above avoids it for the common case.
        if !found_direct {
            let mut local_pb = slapi_r_plugin::pblock::Pblock::new();
            populate_set(&mut local_pb, config, plugin_id);
        }
    }
}


/// Handle reverse-reference updates for `%referred(set, ref_attr, ...)`.
///
/// When a non-source entry (e.g. a user) is modified, any attributes listed in
/// `config.inref_attrs` (the `ref_attr` from each `%referred` call) may contain
/// DNs of source entries (e.g. groups) whose compat entries need re-synthesizing.
fn update_inref_entries(
    pb: &mut PblockRef,
    modified_entry: &EntryRef,
    configs: &[SetConfig],
    plugin_id: PluginIdRef,
) {
    for config in configs {
        if config.inref_attrs.is_empty() {
            continue;
        }
        for inref_attr in &config.inref_attrs {
            let source_dns = modified_entry.get_attr_strings(inref_attr);
            for source_dn in source_dns {
                if let Ok(source_sdn) = slapi_r_plugin::dn::Sdn::try_from(source_dn.as_str()) {
                    // Only re-synthesize entries within a configured source base.
                    // Entries outside the bases (e.g. groups referenced by memberOf
                    // on a user entry) must not produce spurious compat entries.
                    let in_base = config.bases.iter().any(|base| {
                        source_sdn.is_below_suffix(&**base)
                    });
                    if !in_base {
                        continue;
                    }
                    if let Err(e) = slapi_r_plugin::search::Search::for_each(
                        &source_sdn,
                        slapi_r_plugin::search::SearchScope::Base,
                        config.entry_filter.as_str(),
                        plugin_id,
                        |entry| {
                            set_entry_from(pb, entry, config, plugin_id);
                        },
                    ) {
                        log_error_fn!(ErrorLevel::Error, "update_inref_entries",
                            "search failed base={} filter={}: {:?}",
                            source_dn, config.entry_filter, e);
                    }
                }
            }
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
