//! Internal LDAP modify operations and modification list builder.
//!
//! The main types here are [`SlapiMods`] (a builder for the modification list)
//! and [`Modify`] (the operation itself).
//!
//! # Typical usage
//!
//! ```rust,ignore
//! let mut mods = SlapiMods::new();
//! mods.add("krbPrincipalName", &principal);
//! mods.add("objectClass", "krbPrincipalAux");
//! mods.replace("ipaNTSecurityIdentifier", &sid);
//! mods.delete_value("memberOf", &old_group);
//!
//! Modify::new(&target_sdn, mods, plugin_id())?.execute()?;
//! ```

use crate::ber::ol_berval;
use crate::dn::{Sdn, SdnRef};
use crate::entry::EntryRef;
use crate::error::{LDAPError, PluginError};
use crate::pblock::Pblock;
use crate::plugin::PluginIdRef;
use crate::time::generalised_from;
use crate::value::{slapi_value, ValueArray};

use std::convert::TryFrom;
use std::ffi::CString;
use std::ops::Deref;
use std::os::raw::c_char;

extern "C" {
    /// Set up an internal modify pblock.
    ///
    /// Fills `pb` with the target DN, the modification list, optional controls,
    /// an optional unique-ID override, and the plugin identity token.
    /// `op_flags` may be 0 or a combination of `SLAPI_OP_FLAG_*` constants.
    fn slapi_modify_internal_set_pb_ext(
        pb: *const libc::c_void,
        dn: *const libc::c_void,
        mods: *const *const libc::c_void,
        controls: *const *const libc::c_void,
        uniqueid: *const c_char,
        plugin_ident: *const libc::c_void,
        op_flags: i32,
    );

    /// Execute the internal modify operation described by `pb`.
    ///
    /// The operation result code is written to `SLAPI_PLUGIN_OPRETURN` in the
    /// pblock.  Returns 0 on success; the result code must be read separately
    /// with `slapi_pblock_get(pb, SLAPI_PLUGIN_OPRETURN, …)`.
    fn slapi_modify_internal_pb(pb: *const libc::c_void) -> i32;

    /// Free a `Slapi_Mods *` struct previously allocated with `slapi_mods_new`.
    ///
    /// Accepts a pointer-to-pointer so it can set the caller's pointer to NULL.
    fn slapi_mods_free(smods: *mut *mut libc::c_void);

    /// Return the underlying `LDAPMod **` array of a `Slapi_Mods` by reference.
    ///
    /// The returned pointer is owned by `smods` and must not be freed
    /// independently.  It is valid until `smods` is freed.
    fn slapi_mods_get_ldapmods_byref(smods: *mut libc::c_void) -> *const *const libc::c_void;

    /// Allocate a new, empty `Slapi_Mods` struct.
    ///
    /// Must be freed with [`slapi_mods_free`].
    fn slapi_mods_new() -> *mut libc::c_void;

    /// Append a modification with a `Slapi_Value **` value array.
    ///
    /// `mtype` is `LDAP_MOD_ADD`, `LDAP_MOD_DELETE`, or `LDAP_MOD_REPLACE`.
    /// DS copies the values into its own storage.
    fn slapi_mods_add_mod_values(
        smods: *mut libc::c_void,
        mtype: i32,
        attrtype: *const c_char,
        value: *const *const slapi_value,
    );

    /// Append a modification with a single string value.
    ///
    /// `mtype` is `LDAP_MOD_ADD`, `LDAP_MOD_DELETE`, or `LDAP_MOD_REPLACE`.
    /// DS copies both the attribute name and the value.
    fn slapi_mods_add_string(
        smods: *mut libc::c_void,
        mtype: i32,
        attrtype: *const c_char,
        value: *const c_char,
    );
}

/// The type of an LDAP modification.
///
/// Corresponds to `LDAP_MOD_ADD`, `LDAP_MOD_DELETE`, and `LDAP_MOD_REPLACE`
/// from the LDAP C SDK.
#[derive(Debug)]
#[repr(i32)]
pub enum ModType {
    /// `LDAP_MOD_ADD` (0) — add one or more values to the attribute.
    Add = 0,
    /// `LDAP_MOD_DELETE` (1) — delete one or more values from the attribute,
    /// or the entire attribute when no values are specified.
    Delete = 1,
    /// `LDAP_MOD_REPLACE` (2) — replace all existing values with the supplied
    /// values, or delete the attribute when no values are specified.
    Replace = 2,
}

/// A builder for an LDAP modification list (`Slapi_Mods`).
///
/// Call [`add`], [`replace`], or [`delete_value`] to append modifications,
/// then pass the completed `SlapiMods` to [`Modify::new`] to execute them.
///
/// `SlapiMods` owns the `Slapi_Mods` pointer and frees it via
/// `slapi_mods_free` on drop.
///
/// [`add`]: SlapiMods::add
/// [`replace`]: SlapiMods::replace
/// [`delete_value`]: SlapiMods::delete_value
pub struct SlapiMods {
    /// Raw `Slapi_Mods *` allocated by `slapi_mods_new`.
    inner: *mut libc::c_void,
    /// [`ValueArray`] values kept alive until the operation executes.
    ///
    /// `slapi_mods_add_mod_values` stores a pointer into each `ValueArray`;
    /// this `Vec` keeps them alive until `SlapiMods` is dropped.
    vas: Vec<ValueArray>,
}

impl Drop for SlapiMods {
    fn drop(&mut self) {
        unsafe { slapi_mods_free(&mut self.inner) }
    }
}

impl Default for SlapiMods {
    fn default() -> Self {
        Self::new()
    }
}

// ── LdapMod raw types ─────────────────────────────────────────────────────
//
// These provide read-only access to `LDAPMod *` values returned by
// `slapi_mods_get_first_mod` / `slapi_mods_get_next_mod`.  DS always sets
// LDAP_MOD_BVALUES on internal mod lists, so the union is treated as berval**.

/// Internal mirror of `LDAPMod` from `<ldap.h>`.
///
/// Matches the C layout exactly. Used only through `LdapModRef`.
#[repr(C)]
#[allow(clippy::struct_field_names)]
struct LdapModRaw {
    mod_op: libc::c_int,
    mod_type: *const c_char,
    /// `union { char **modv_strvals; struct berval **modv_bvals; }` — DS
    /// always uses the berval** member (`LDAP_MOD_BVALUES` is always set).
    mod_vals: *const *const ol_berval,
}

/// A borrowed, read-only view of a single `LDAPMod *` from a [`SlapiMods`].
///
/// Obtained by iterating with [`SlapiMods::iter_mods`].  Valid for the
/// lifetime of the iterator.
pub struct LdapModRef {
    raw: *const LdapModRaw,
}

impl LdapModRef {
    /// The modification operation, with `LDAP_MOD_BVALUES (0x80)` masked out.
    #[must_use]
    pub fn op(&self) -> ModType {
        // SAFETY: raw is a valid DS-managed LDAPMod*.
        let op = unsafe { (*self.raw).mod_op } & 0x0f;
        match op {
            1 => ModType::Delete,
            2 => ModType::Replace,
            _ => ModType::Add,
        }
    }

    /// Return `true` if this mod's attribute type is schema-equivalent to `attr`.
    ///
    /// Uses `slapi_attr_types_equivalent` so that aliases such as `"cn"` and
    /// `"commonName"` compare as equal.
    #[must_use]
    pub fn attr_is(&self, attr: &str) -> bool {
        // SAFETY: mod_type is a DS-managed C string valid for this operation.
        let mod_type = unsafe { (*self.raw).mod_type };
        if mod_type.is_null() {
            return false;
        }
        let type_str = unsafe { std::ffi::CStr::from_ptr(mod_type).to_str().unwrap_or("") };
        crate::entry::attr_types_equivalent(type_str, attr)
    }

    /// Return the bytes of the **first** berval value, or `None` when the
    /// value list is null or empty.
    #[must_use]
    pub fn first_berval_bytes(&self) -> Option<&[u8]> {
        self.bervals().next()
    }

    /// Return an iterator over all berval values in this mod.
    ///
    /// Yields `&[u8]` byte slices owned by DS, valid for the lifetime of `self`.
    #[must_use]
    pub fn bervals(&self) -> BerValsIter<'_> {
        // SAFETY: raw is a valid DS-managed LDAPMod*.
        BerValsIter {
            ptr: unsafe { (*self.raw).mod_vals },
            _marker: std::marker::PhantomData,
        }
    }
}

/// Iterator over the berval values of one [`LdapModRef`].
///
/// Yields `&[u8]` slices valid for the lifetime of the parent `LdapModRef`.
pub struct BerValsIter<'a> {
    ptr: *const *const ol_berval,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> Iterator for BerValsIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.ptr.is_null() {
            return None;
        }
        // SAFETY: DS guarantees the berval array is null-terminated.
        let bv_ptr = unsafe { *self.ptr };
        if bv_ptr.is_null() {
            return None;
        }
        let bv = unsafe { &*bv_ptr };
        let slice = if bv.data.is_null() || bv.len == 0 {
            &[][..]
        } else {
            // SAFETY: bv.data is DS-owned and valid for the operation lifetime.
            unsafe { std::slice::from_raw_parts(bv.data, bv.len) }
        };
        // SAFETY: advancing within the null-terminated berval array.
        self.ptr = unsafe { self.ptr.add(1) };
        Some(slice)
    }
}

/// Iterator over all mods in a [`SlapiMods`], obtained from [`SlapiMods::iter_mods`].
pub struct LdapModsIter<'a> {
    smods: *mut libc::c_void,
    current: *mut libc::c_void,
    _marker: std::marker::PhantomData<&'a mut SlapiMods>,
}

impl Iterator for LdapModsIter<'_> {
    type Item = LdapModRef;

    fn next(&mut self) -> Option<Self::Item> {
        if self.current.is_null() {
            return None;
        }
        let result = LdapModRef {
            raw: self.current as *const LdapModRaw,
        };
        // SAFETY: smods is valid for the iterator's lifetime (borrowed from SlapiMods).
        self.current = unsafe { crate::ffi::slapi_mods_get_next_mod(self.smods) };
        Some(result)
    }
}

// ── Slapi_Mod cursor API ───────────────────────────────────────────────────
//
// `slapi_mods_get_first_smod` / `slapi_mods_get_next_smod` use a separate
// `Slapi_Mod *` cursor (not the `LDAPMod *` cursor used by `iter_mods`).
// The cursor-based API supports mutation (e.g. `slapi_mod_remove_value`),
// which the read-only `LdapModRef` / `LdapModsIter` API does not.

/// A mutable reference to one entry in a [`SlapiMods`] list, obtained via
/// the `Slapi_Mod` cursor API.
///
/// Passed to the closure of [`SlapiMods::for_each_smod_mut`].  Valid only
/// for the duration of a single closure call; the cursor is reset between
/// calls by `slapi_mod_done`.
pub struct SmodRef {
    /// `Slapi_Mod *` cursor allocated by `slapi_mod_new` and owned by
    /// `for_each_smod_mut`.  Must not be freed or aliased independently.
    raw: *mut libc::c_void,
}

impl SmodRef {
    /// The attribute type name of this mod, or `""` if unavailable.
    ///
    /// The returned `&str` borrows from DS-managed memory valid until
    /// `slapi_mod_done` is called on the cursor, which happens only after
    /// this closure call returns.
    #[must_use]
    pub fn attr_name(&self) -> &str {
        // SAFETY: self.raw is a valid Slapi_Mod* cursor filled by
        // slapi_mods_get_first/next_smod; it remains valid until slapi_mod_done
        // is called after this closure returns.
        let type_ptr = unsafe { crate::ffi::slapi_mod_get_type(self.raw) };
        if type_ptr.is_null() {
            return "";
        }
        // SAFETY: type_ptr is a DS-managed C string valid for the cursor lifetime.
        unsafe { std::ffi::CStr::from_ptr(type_ptr).to_str().unwrap_or("") }
    }

    /// The modification operation type, with `LDAP_MOD_BVALUES (0x80)` masked out.
    #[must_use]
    pub fn op(&self) -> ModType {
        // SAFETY: self.raw is a valid Slapi_Mod* cursor.
        let op = unsafe { crate::ffi::slapi_mod_get_operation(self.raw) } & 0x0f;
        match op {
            1 => ModType::Delete,
            2 => ModType::Replace,
            _ => ModType::Add,
        }
    }

    /// The number of values currently in this mod.
    #[must_use]
    pub fn num_values(&self) -> i32 {
        // SAFETY: self.raw is a valid Slapi_Mod* cursor.
        unsafe { crate::ffi::slapi_mod_get_num_values(self.raw) }
    }

    /// Return the string representation of the **first** value in this mod,
    /// or `None` if there are no values or the value is not valid UTF-8.
    ///
    /// Also resets the internal value iteration cursor to the start of the
    /// value list.
    #[must_use]
    pub fn first_value_as_str(&self) -> Option<String> {
        // SAFETY: self.raw is a valid Slapi_Mod* cursor; slapi_mod_get_first_value
        // resets the internal value iterator and returns the first Slapi_Value*
        // (or NULL if the list is empty).
        let sv = unsafe { crate::ffi::slapi_mod_get_first_value(self.raw) };
        if sv.is_null() {
            return None;
        }
        // SAFETY: sv is a valid Slapi_Value* managed by DS for this operation.
        let s_ptr = unsafe { crate::ffi::slapi_value_get_string(sv) };
        if s_ptr.is_null() {
            return None;
        }
        // SAFETY: s_ptr is a DS-managed C string valid for the operation lifetime.
        Some(
            unsafe { std::ffi::CStr::from_ptr(s_ptr) }
                .to_string_lossy()
                .into_owned(),
        )
    }

    /// Remove the value currently pointed to by the value iterator from this mod.
    ///
    /// After calling [`first_value_as_str`], this removes that first value.
    /// After the removal the iterator advances automatically; call
    /// [`first_value_as_str`] again to access the next value (if any).
    ///
    /// [`first_value_as_str`]: SmodRef::first_value_as_str
    pub fn remove_current_value(&mut self) {
        // SAFETY: self.raw is a valid Slapi_Mod* cursor; slapi_mod_remove_value
        // removes the current value from the cursor's internal value list and
        // advances the iterator.
        unsafe { crate::ffi::slapi_mod_remove_value(self.raw) }
    }
}

impl SlapiMods {
    /// Create a new, empty modification list.
    #[must_use]
    pub fn new() -> Self {
        SlapiMods {
            inner: unsafe { slapi_mods_new() },
            vas: Vec::new(),
        }
    }

    /// Append a modification with a single string value.
    ///
    /// Calls `slapi_mods_add_string`, which copies both the attribute name and
    /// the value into DS storage.  The `modtype` determines whether the value
    /// is added, deleted, or used to replace all existing values.
    ///
    /// # Panics
    ///
    /// Panics if `attrtype` or `value` contains an interior NUL byte.
    pub fn add_string(&mut self, modtype: ModType, attrtype: &str, value: &str) {
        let c_attr = CString::new(attrtype).expect("invalid attr name");
        let c_val = CString::new(value).expect("invalid value");
        unsafe {
            slapi_mods_add_string(self.inner, modtype as i32, c_attr.as_ptr(), c_val.as_ptr());
        }
    }

    /// Append a modification with a [`ValueArray`].
    ///
    /// The `ValueArray` is moved into `SlapiMods` and kept alive until this
    /// `SlapiMods` is dropped.  `slapi_mods_add_mod_values` stores a pointer
    /// into the array, so the values must not be freed earlier.
    ///
    /// # Panics
    ///
    /// Panics if `attrtype` contains an interior NUL byte.
    pub fn append(&mut self, modtype: ModType, attrtype: &str, values: ValueArray) {
        let vas = values.as_ptr();
        self.vas.push(values);
        let c_attrtype = CString::new(attrtype).expect("failed to allocate attrtype");
        unsafe { slapi_mods_add_mod_values(self.inner, modtype as i32, c_attrtype.as_ptr(), vas) };
    }

    /// Builder shorthand: add a string value to an attribute (`LDAP_MOD_ADD`).
    ///
    /// Returns `&mut Self` for method chaining.
    pub fn add(&mut self, attr: &str, val: &str) -> &mut Self {
        self.add_string(ModType::Add, attr, val);
        self
    }

    /// Builder shorthand: replace all values of an attribute (`LDAP_MOD_REPLACE`).
    ///
    /// Returns `&mut Self` for method chaining.
    pub fn replace(&mut self, attr: &str, val: &str) -> &mut Self {
        self.add_string(ModType::Replace, attr, val);
        self
    }

    /// Builder shorthand: delete a specific value from an attribute (`LDAP_MOD_DELETE`).
    ///
    /// Returns `&mut Self` for method chaining.
    pub fn delete_value(&mut self, attr: &str, val: &str) -> &mut Self {
        self.add_string(ModType::Delete, attr, val);
        self
    }

    /// Add or replace a generalised-time attribute (`YYYYMMDDHHmmssZ`).
    ///
    /// Mirrors `ipapwd_setdate()` from the C `ipa-pwd-extop` plugin.
    ///
    /// - If `remove` is `true`: deletes the attribute (only if `source` has it).
    /// - Otherwise: replaces the value when the attribute already exists on
    ///   `source`, or adds it when absent.  Pass `source = None` to force
    ///   an `LDAP_MOD_ADD` regardless (e.g. when the entry is newly created).
    pub fn set_date(
        &mut self,
        source: Option<&EntryRef>,
        attr: &str,
        date: libc::time_t,
        remove: bool,
    ) {
        let exists = source.is_some_and(|e| e.get_attr_charptr(attr).is_some());
        if remove {
            if exists {
                self.delete_attr(attr);
            }
            return;
        }
        let time_str = generalised_from(date);
        if exists {
            self.replace(attr, &time_str);
        } else {
            self.add(attr, &time_str);
        }
    }

    /// Create a `SlapiMods` that takes ownership of an existing `LDAPMod **`
    /// retrieved from a pblock (e.g. `SLAPI_MODIFY_MODS`).
    ///
    /// Uses `slapi_mods_new` + `slapi_mods_init_passin`.  You **must** call
    /// [`passout`] before this `SlapiMods` is dropped to retrieve the
    /// (possibly extended) mod list and set it back in the pblock.  If
    /// `passout` is not called, newly appended mods will be leaked.
    ///
    /// # Safety
    /// `raw_mods` must be the `LDAPMod **` from the current SLAPI operation's
    /// pblock; it must not be freed or aliased independently after this call.
    ///
    /// [`passout`]: SlapiMods::passout
    pub unsafe fn from_passin(raw_mods: *mut *mut libc::c_void) -> Self {
        let inner = slapi_mods_new();
        // SAFETY: slapi_mods_init_passin marks the smods as non-owning
        // (free_mods=0) so slapi_mods_free later only frees the wrapper.
        crate::ffi::slapi_mods_init_passin(inner, raw_mods);
        SlapiMods {
            inner,
            vas: Vec::new(),
        }
    }

    /// Return the `LDAPMod **` for reinserting into the pblock.
    ///
    /// After this call the `SlapiMods` no longer holds a reference to the mod
    /// list; the subsequent `drop` will only free the empty `Slapi_Mods` wrapper.
    ///
    /// Call this before `SlapiMods` is dropped whenever it was created with
    /// [`from_passin`].
    ///
    /// [`from_passin`]: SlapiMods::from_passin
    pub fn passout(&mut self) -> *mut *mut libc::c_void {
        // SAFETY: self.inner is a valid Slapi_Mods *; passout clears its
        // internal pointer and returns the (possibly reallocated) LDAPMod**.
        unsafe { crate::ffi::slapi_mods_get_ldapmods_passout(self.inner) }
    }

    /// Iterate over the current mods via
    /// `slapi_mods_get_first_mod` / `slapi_mods_get_next_mod`.
    ///
    /// Each call resets the iteration cursor to the first mod, so multiple
    /// passes over the list are allowed (call `iter_mods` again for each pass).
    /// Only one active iterator per `SlapiMods` at a time (the cursor is stored
    /// inside the `Slapi_Mods`).
    pub fn iter_mods(&mut self) -> LdapModsIter<'_> {
        // SAFETY: self.inner is a valid Slapi_Mods *; get_first_mod resets the
        // iteration cursor and returns the first LDAPMod* or NULL.
        let first = unsafe { crate::ffi::slapi_mods_get_first_mod(self.inner) };
        LdapModsIter {
            smods: self.inner,
            current: first,
            _marker: std::marker::PhantomData,
        }
    }

    /// Delete all values of an attribute (`LDAP_MOD_DELETE` with NULL value array).
    ///
    /// Equivalent to `slapi_mods_add_mod_values(smods, LDAP_MOD_DELETE, attr, NULL)`.
    /// Use this when you want to unconditionally remove the entire attribute from an
    /// entry rather than deleting a specific value.
    ///
    /// Returns `&mut Self` for method chaining.
    ///
    /// # Panics
    ///
    /// Panics if `attrtype` contains an interior NUL byte.
    pub fn delete_attr(&mut self, attrtype: &str) -> &mut Self {
        let c_attrtype = CString::new(attrtype).expect("invalid attr name");
        // SAFETY: passing NULL as the value array to slapi_mods_add_mod_values
        // is the SLAPI convention for "delete all values of this attribute".
        unsafe {
            slapi_mods_add_mod_values(
                self.inner,
                ModType::Delete as i32,
                c_attrtype.as_ptr(),
                std::ptr::null(),
            );
        }
        self
    }

    /// Visit each mod in this list mutably via the `Slapi_Mod` cursor API.
    ///
    /// Unlike [`iter_mods`] (which provides read-only [`LdapModRef`] views),
    /// this method exposes a [`SmodRef`] that allows removing individual values
    /// via [`SmodRef::remove_current_value`].
    ///
    /// The closure receives one `&mut SmodRef` per mod.  The cursor is reset
    /// by `slapi_mod_done` between invocations, so a `SmodRef` reference must
    /// not escape the closure.
    ///
    /// [`iter_mods`]: SlapiMods::iter_mods
    pub fn for_each_smod_mut<F: FnMut(&mut SmodRef)>(&mut self, mut f: F) {
        // SAFETY: slapi_mod_new allocates an empty Slapi_Mod cursor on the heap.
        let cursor = unsafe { crate::ffi::slapi_mod_new() };
        // SAFETY: slapi_mods_get_first_smod fills `cursor` with the first mod's
        // data and returns `cursor` on success, or NULL if there are no mods.
        let mut rc = unsafe { crate::ffi::slapi_mods_get_first_smod(self.inner, cursor) };
        while !rc.is_null() {
            let mut smod_ref = SmodRef { raw: cursor };
            f(&mut smod_ref);
            // SAFETY: slapi_mod_done clears the cursor's internal data so the
            // next slapi_mods_get_next_smod call can fill it fresh.
            unsafe { crate::ffi::slapi_mod_done(cursor) };
            rc = unsafe { crate::ffi::slapi_mods_get_next_smod(self.inner, cursor) };
        }
        // SAFETY: slapi_mod_free frees the cursor allocated by slapi_mod_new.
        // A local mutable binding is required because slapi_mod_free takes
        // *mut *mut c_void so it can NULL the caller's pointer after freeing.
        let mut cursor_ptr = cursor;
        unsafe { crate::ffi::slapi_mod_free(&mut cursor_ptr) };
    }
}

/// An internal LDAP modify operation, ready to execute.
///
/// Created with [`Modify::new`], executed with [`Modify::execute`].
/// Holds both the pblock (`Pblock`) and the modification list (`SlapiMods`)
/// to ensure the mods pointer remains valid until after the operation runs.
pub struct Modify {
    /// Pblock set up by `slapi_modify_internal_set_pb_ext`.
    pb: Pblock,
    /// Modification list kept alive for the duration of the operation.
    mods: SlapiMods,
}

/// The result of a successful [`Modify::execute`] call.
///
/// Holds the pblock that was used for the operation so that its RAII cleanup
/// (`slapi_pblock_destroy`) runs correctly on drop.  Contains no query results
/// — if you need the post-modify state of the entry, fetch it separately.
pub struct ModifyResult {
    /// The pblock used for the modify operation; destroyed on drop.
    _pb: Pblock,
}

impl Modify {
    /// Set up an internal modify operation for `dn` using the given `mods`.
    ///
    /// Calls `slapi_modify_internal_set_pb_ext` with:
    /// - the target DN pointer from `dn`
    /// - the `LDAPMod **` array from `mods` (obtained via
    ///   `slapi_mods_get_ldapmods_byref`)
    /// - `controls = NULL` (no LDAP controls)
    /// - `uniqueid = NULL` (no unique-ID override)
    /// - the plugin identity from `plugin_id`
    /// - `op_flags = 0`
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Pblock)` if pblock setup fails.
    pub fn new(dn: &SdnRef, mods: SlapiMods, plugin_id: PluginIdRef) -> Result<Self, PluginError> {
        let pb = Pblock::new();
        let lmods = unsafe { slapi_mods_get_ldapmods_byref(mods.inner) };
        // OP_FLAG_ACTION_LOG_ACCESS

        unsafe {
            slapi_modify_internal_set_pb_ext(
                pb.deref().as_ptr(),
                dn.as_ptr(),
                lmods,
                std::ptr::null(),
                std::ptr::null(),
                plugin_id.raw_pid,
                0_i32,
            );
        }

        Ok(Modify { pb, mods })
    }

    /// Execute the modify operation.
    ///
    /// Calls `slapi_modify_internal_pb`, then reads `SLAPI_PLUGIN_OPRETURN`
    /// from the pblock.
    ///
    /// The `SlapiMods` is consumed here; the pblock is transferred to the
    /// returned [`ModifyResult`] and freed on its drop.
    ///
    /// # Errors
    ///
    /// Returns `Err(LDAPError)` for any non-zero result code from the modify operation.
    pub fn execute(self) -> Result<ModifyResult, LDAPError> {
        let Modify {
            mut pb,
            mods: _mods,
        } = self;
        unsafe { slapi_modify_internal_pb(pb.deref().as_ptr()) };
        let result = pb.get_op_result();

        match result {
            0 => Ok(ModifyResult { _pb: pb }),
            _e => Err(LDAPError::from(result)),
        }
    }

    /// Convenience shorthand: create and immediately execute an internal modify.
    ///
    /// Mirrors `ipapwd_apply_mods()` from the C `ipa-pwd-extop` plugin.
    /// Converts `dn` to an [`Sdn`], sets up the pblock via [`Modify::new`],
    /// and calls [`Modify::execute`].
    ///
    /// # Errors
    ///
    /// Returns `Err(LDAPError)` on any failure (including DN parse errors and
    /// DS-reported LDAP errors).
    pub fn apply(dn: &str, smods: SlapiMods, plugin_id: PluginIdRef) -> Result<(), LDAPError> {
        let sdn = Sdn::try_from(dn).map_err(|()| LDAPError::Operation)?;
        Modify::new(&sdn, smods, plugin_id)
            .map_err(|_| LDAPError::Operation)?
            .execute()
            .map(|_| ())
    }
}
