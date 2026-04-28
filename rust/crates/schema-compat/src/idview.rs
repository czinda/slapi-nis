// SPDX-License-Identifier: GPL-2.0-or-later
// Allow `&mut ptr` as FFI out-pointer argument; all usages are intentional
// and inside unsafe blocks.
#![allow(clippy::borrow_as_ptr)]
//! `FreeIPA` ID-view override processing.
//!
//! Ported from `back-sch-idview.c`.  Applies per-view attribute overrides to
//! synthesized virtual entries so that administrators can override POSIX
//! attributes (UID, GID, home directory, login shell, etc.) per ID view.
//!
//! # ID view model
//!
//! An ID view is a container at `cn=<view>,cn=views,cn=accounts,<suffix>`.
//! Each entry inside the view with `objectClass: ipaOverrideAnchor` may carry
//! override attribute values keyed by `ipaAnchorUUID`.  When a synthesized
//! entry's `ipaAnchorUUID` matches an override entry, the override's attributes
//! (minus a filter list of metadata attributes) replace the entry's attributes
//! in place.
//!
//! If `memberUid` is present, each member is looked up against
//! `ipaOriginalUid` in the override entries and the `uid` value from the
//! matching override is used instead.

use std::ffi::{CStr, CString};
use std::ptr;

use slapi_r_plugin::ffi as slapi_ffi;
use slapi_r_plugin::prelude::*;

// ── Metadata attribute filter ─────────────────────────────────────────────────

/// Attributes from override entries that are silently ignored.
const FILTEROUT_ATTRS: &[&str] = &[
    "objectclass",
    "creatorsname",
    "modifiersname",
    "createtimestamp",
    "modifytimestamp",
    "parentid",
    "entryusn",
    "entryid",
    "entrydn",
    "ipaoriginaluid",
    "ipaanchoruuid",
    "nsuniqueid",
    "ipasshpubkey",
];

// ── IPA attribute constants ───────────────────────────────────────────────────

const ATTR_ANCHOR_UUID: &str = "ipaAnchorUUID";
const ATTR_ORIGINAL_UID: &str = "ipaOriginalUid";
const ATTR_MEMBER_UID: &str = "memberUid";
const ATTR_UID: &str = "uid";
const OBJECT_CLASS_OVERRIDE_ANCHOR: &str = "ipaOverrideAnchor";

// ── Override entry: attribute replacement ─────────────────────────────────────

/// Apply attribute overrides from `override_entry` onto `target`.
///
/// Replaces every attribute in `target` that appears in `override_entry` (and
/// is not in the [`FILTEROUT_ATTRS`] list).  Mirroring step 2 of
/// `idview_process_overrides` in `back-sch-idview.c`.
fn apply_attr_overrides(target: *mut libc::c_void, override_entry: *const libc::c_void) {
    if target.is_null() || override_entry.is_null() {
        return;
    }

    let mut attr: *mut libc::c_void = ptr::null_mut();
    // SAFETY: `override_entry` is a valid Slapi_Entry*.
    let rc = unsafe { slapi_ffi::slapi_entry_first_attr(override_entry, &mut attr) };
    if rc != 0 {
        return;
    }

    loop {
        if attr.is_null() {
            break;
        }

        let mut type_ptr: *mut libc::c_char = ptr::null_mut();
        // SAFETY: `attr` is a valid Slapi_Attr*.
        let rc = unsafe { slapi_ffi::slapi_attr_get_type(attr, &mut type_ptr) };
        if rc != 0 || type_ptr.is_null() {
            let mut next: *mut libc::c_void = ptr::null_mut();
            // SAFETY: `override_entry` and `attr` are valid.
            if unsafe { slapi_ffi::slapi_entry_next_attr(override_entry, attr, &mut next) } != 0 {
                break;
            }
            attr = next;
            continue;
        }

        // SAFETY: `type_ptr` is a valid, nul-terminated C string owned by `attr`.
        let attr_type = unsafe { CStr::from_ptr(type_ptr) }.to_str().unwrap_or("");

        // Skip metadata attributes.
        let filtered = FILTEROUT_ATTRS
            .iter()
            .any(|&fa| fa.eq_ignore_ascii_case(attr_type));

        if !filtered {
            let Ok(c_type) = CString::new(attr_type) else {
                let mut next: *mut libc::c_void = ptr::null_mut();
                unsafe { slapi_ffi::slapi_entry_next_attr(override_entry, attr, &mut next) };
                attr = next;
                continue;
            };

            // Delete existing values then add the override valueset.
            let mut override_vs: *mut libc::c_void = ptr::null_mut();
            // SAFETY: `attr` is valid.
            if unsafe { slapi_ffi::slapi_attr_get_valueset(attr, &mut override_vs) } == 0
                && !override_vs.is_null()
            {
                // SAFETY: `target` and `c_type` are valid.
                unsafe {
                    slapi_ffi::slapi_entry_attr_delete(target, c_type.as_ptr());
                    slapi_ffi::slapi_entry_add_valueset(target, c_type.as_ptr(), override_vs);
                }
                // slapi_entry_add_valueset consumes override_vs.
            }
        }

        let mut next: *mut libc::c_void = ptr::null_mut();
        // SAFETY: `override_entry` and `attr` are valid.
        let rc = unsafe { slapi_ffi::slapi_entry_next_attr(override_entry, attr, &mut next) };
        if rc != 0 {
            break;
        }
        attr = next;
    }
}

// ── memberUid override ────────────────────────────────────────────────────────

/// For each `memberUid` value in `target`, find any override with
/// `ipaOriginalUid: <value>` and replace the `memberUid` with the override's
/// `uid` value.  Mirroring step 3 of `idview_process_overrides`.
fn apply_member_uid_overrides(
    target: *mut libc::c_void,
    overrides: &[*const libc::c_void],
) {
    if target.is_null() || overrides.is_empty() {
        return;
    }

    let Ok(c_member_uid) = CString::new(ATTR_MEMBER_UID) else { return };
    let Ok(c_orig_uid) = CString::new(ATTR_ORIGINAL_UID) else { return };
    let Ok(c_uid) = CString::new(ATTR_UID) else { return };

    let mut member_attr: *mut libc::c_void = ptr::null_mut();
    // SAFETY: `target` is a valid Slapi_Entry*.
    let rc = unsafe {
        slapi_ffi::slapi_entry_attr_find(target, c_member_uid.as_ptr(), &mut member_attr)
    };
    if rc != 0 || member_attr.is_null() {
        return;
    }

    // Collect existing memberUid values.
    let mut existing_members: Vec<*const libc::c_void> = Vec::new();
    let mut val: *const libc::c_void = ptr::null();
    // SAFETY: `member_attr` is valid.
    let mut hint = unsafe { slapi_ffi::slapi_attr_first_value(member_attr, &mut val) };
    while hint >= 0 {
        if !val.is_null() {
            existing_members.push(val);
        }
        // SAFETY: same.
        hint = unsafe { slapi_ffi::slapi_attr_next_value(member_attr, hint, &mut val) };
    }

    if existing_members.is_empty() {
        return;
    }

    // Build a new valueset with (possibly overridden) uid values.
    let new_vs = unsafe { slapi_ffi::slapi_valueset_new() };
    if new_vs.is_null() {
        return;
    }

    for &member_val in &existing_members {
        let member_str = unsafe {
            let p = slapi_ffi::slapi_value_get_string(member_val);
            if p.is_null() {
                continue;
            }
            CStr::from_ptr(p).to_str().unwrap_or("")
        };

        // Look for an override with ipaOriginalUid == member_str.
        let mut replacement: *const libc::c_void = ptr::null();
        'outer: for &ov in overrides {
            if ov.is_null() {
                continue;
            }
            let mut orig_attr: *mut libc::c_void = ptr::null_mut();
            // SAFETY: `ov` is a valid Slapi_Entry*.
            let rc = unsafe {
                slapi_ffi::slapi_entry_attr_find(ov, c_orig_uid.as_ptr(), &mut orig_attr)
            };
            if rc != 0 || orig_attr.is_null() {
                continue;
            }
            let mut orig_val: *const libc::c_void = ptr::null();
            // SAFETY: `orig_attr` is valid.
            let hint = unsafe { slapi_ffi::slapi_attr_first_value(orig_attr, &mut orig_val) };
            if hint < 0 || orig_val.is_null() {
                continue;
            }
            let orig_str = unsafe {
                let p = slapi_ffi::slapi_value_get_string(orig_val);
                if p.is_null() {
                    continue;
                }
                CStr::from_ptr(p).to_str().unwrap_or("")
            };
            if orig_str.eq_ignore_ascii_case(member_str) {
                // Found a matching override — get its 'uid' value.
                let mut uid_attr: *mut libc::c_void = ptr::null_mut();
                let rc = unsafe {
                    slapi_ffi::slapi_entry_attr_find(ov, c_uid.as_ptr(), &mut uid_attr)
                };
                if rc != 0 || uid_attr.is_null() {
                    continue;
                }
                let mut uid_val: *const libc::c_void = ptr::null();
                let hint = unsafe { slapi_ffi::slapi_attr_first_value(uid_attr, &mut uid_val) };
                if hint >= 0 && !uid_val.is_null() {
                    replacement = uid_val;
                    break 'outer;
                }
            }
        }

        let to_add = if replacement.is_null() { member_val } else { replacement };
        // SAFETY: `new_vs` and `to_add` are valid.
        unsafe { slapi_ffi::slapi_valueset_add_value(new_vs, to_add) };
    }

    // Replace memberUid attribute with the new valueset.
    // SAFETY: `target`, `c_member_uid`, `new_vs` are valid.
    unsafe {
        slapi_ffi::slapi_entry_attr_delete(target, c_member_uid.as_ptr());
        slapi_ffi::slapi_entry_add_valueset(target, c_member_uid.as_ptr(), new_vs);
    }
    // slapi_entry_add_valueset consumes new_vs.
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Apply ID-view overrides to a raw `Slapi_Entry *`.
///
/// Searches `view_base_dn` for `(objectClass=ipaOverrideAnchor)` entries and,
/// for each synthesized entry whose `ipaAnchorUUID` matches an override entry,
/// replaces attribute values with those from the override.
///
/// Does nothing if `view_base_dn` is empty, the internal search fails, or no
/// matching override is found.
///
/// # Safety
///
/// `raw_entry` must be a valid, non-null `Slapi_Entry *`.  The entry is
/// modified in place.
pub unsafe fn apply_idview_raw(
    raw_entry: *mut libc::c_void,
    view_base_dn: &str,
    plugin_id: PluginIdRef,
) {
    if view_base_dn.is_empty() || raw_entry.is_null() {
        return;
    }

    // Collect override entries via an internal search.
    let Ok(view_base) = Sdn::try_from(view_base_dn) else {
        return;
    };

    let mut overrides: Vec<*const libc::c_void> = Vec::new();

    let _ = Search::for_each(
        &view_base,
        SearchScope::Subtree,
        &format!("(objectClass={OBJECT_CLASS_OVERRIDE_ANCHOR})"),
        plugin_id,
        |e| {
            // Dup the entry so we can use it after the search completes.
            let dup = slapi_ffi::slapi_entry_dup(e.as_ptr().cast());
            if !dup.is_null() {
                overrides.push(dup.cast::<libc::c_void>());
            }
        },
    );

    if overrides.is_empty() {
        return;
    }

    // Find the anchor UUID of the target entry.
    let Ok(c_anchor) = CString::new(ATTR_ANCHOR_UUID) else {
        free_overrides(&overrides);
        return;
    };
    let mut anchor_attr: *mut libc::c_void = ptr::null_mut();
    let rc = slapi_ffi::slapi_entry_attr_find(raw_entry, c_anchor.as_ptr(), &mut anchor_attr);
    if rc != 0 || anchor_attr.is_null() {
        free_overrides(&overrides);
        return;
    }
    let mut anchor_val: *const libc::c_void = ptr::null();
    let hint = slapi_ffi::slapi_attr_first_value(anchor_attr, &mut anchor_val);
    if hint < 0 || anchor_val.is_null() {
        free_overrides(&overrides);
        return;
    }
    let anchor_str = {
        let p = slapi_ffi::slapi_value_get_string(anchor_val);
        if p.is_null() {
            free_overrides(&overrides);
            return;
        }
        CStr::from_ptr(p).to_str().unwrap_or("").to_owned()
    };

    // Match anchor_str against ipaAnchorUUID in override entries.
    let mut matched_override: Option<*const libc::c_void> = None;
    for &ov in &overrides {
        if ov.is_null() {
            continue;
        }
        let mut id_attr: *mut libc::c_void = ptr::null_mut();
        let rc = slapi_ffi::slapi_entry_attr_find(ov, c_anchor.as_ptr(), &mut id_attr);
        if rc != 0 || id_attr.is_null() {
            continue;
        }
        let mut id_val: *const libc::c_void = ptr::null();
        let hint = slapi_ffi::slapi_attr_first_value(id_attr, &mut id_val);
        if hint < 0 || id_val.is_null() {
            continue;
        }
        let id_str = {
            let p = slapi_ffi::slapi_value_get_string(id_val);
            if p.is_null() { continue; }
            CStr::from_ptr(p).to_str().unwrap_or("")
        };
        if id_str.eq_ignore_ascii_case(&anchor_str) {
            matched_override = Some(ov);
            break;
        }
    }

    // Apply attribute overrides and memberUid overrides.
    if let Some(ov) = matched_override {
        apply_attr_overrides(raw_entry, ov);
    }
    apply_member_uid_overrides(raw_entry, &overrides);

    free_overrides(&overrides);
}

fn free_overrides(overrides: &[*const libc::c_void]) {
    for &ov in overrides {
        if !ov.is_null() {
            // SAFETY: entries were dup'd via slapi_entry_dup; we own them.
            unsafe { slapi_ffi::slapi_entry_free(ov.cast_mut()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filterout_attrs_contains_objectclass() {
        assert!(FILTEROUT_ATTRS
            .iter()
            .any(|a| a.eq_ignore_ascii_case("objectclass")));
    }

    #[test]
    fn filterout_attrs_contains_ipaanchoruuid() {
        assert!(FILTEROUT_ATTRS
            .iter()
            .any(|a| a.eq_ignore_ascii_case("ipaanchoruuid")));
    }
}
