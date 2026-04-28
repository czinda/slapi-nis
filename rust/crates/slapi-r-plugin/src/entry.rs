//! SLAPI entry types: [`EntryRef`] (borrowed) and [`OwnedEntry`] (owned).
//!
//! # Types
//!
//! | Type | Ownership | Drop behaviour |
//! |------|-----------|----------------|
//! | [`EntryRef`] | Borrowed (DS owns the memory) | No drop action |
//! | [`OwnedEntry`] | Owned (Rust allocated via `slapi_entry_dup`) | `slapi_entry_free` on drop |
//!
//! `OwnedEntry` derefs to `EntryRef`, so all attribute accessors and mutators
//! are available on both types.
//!
//! # Attribute accessors
//!
//! | Method | Returns |
//! |--------|---------|
//! | `get_attr_charptr(attr)` | `Option<String>` — first value as UTF-8 |
//! | `get_attr_strings(attr)` | `Vec<String>` — all values |
//! | `get_attr_int(attr)` | `i32` — first value (0 if absent) |
//! | `get_attr_ulong(attr)` | `u64` — first value (0 if absent) |
//! | `get_attr_longlong(attr)` | `i64` — first value (0 if absent) |
//! | `get_attr_bool(attr)` | `bool` — first value (false if absent) |
//! | `contains_attr(attr)` | `bool` — attribute is present |
//! | `attr_has_value(attr, val)` | `bool` — attribute has a value equal to `val` |
//! | `attr_numvalues(attr)` | `i32` — number of values (0 if absent) |
//! | `has_objectclass(cls)` | `bool` |
//! | `get_objectclasses()` | `Vec<String>` |
//! | `get_vattr(attr)` | `Option<VirtualAttr>` |
//! | `get_sdnref()` | `SdnRef` |
//! | `get_password_ext()` | `Option<ValueArrayRef>` — clear-text password extension |
//! | `dup()` | `OwnedEntry` |

use crate::dn::SdnRef;
use crate::error::PluginError;
use crate::ffi;
use crate::value::{slapi_value, ValueArray, ValueArrayRef, ValueRef};
use std::ffi::CString;
use std::ops::{Deref, DerefMut};
use std::os::raw::c_char;

extern "C" {
    /// Return the SDN of an entry (borrowed pointer; valid for entry lifetime).
    fn slapi_entry_get_sdn(e: *const libc::c_void) -> *const libc::c_void;

    /// Add a `Slapi_Value` to an attribute.
    ///
    /// DS copies the value.  Returns 0 on success.
    fn slapi_entry_add_value(
        e: *const libc::c_void,
        a: *const c_char,
        v: *const slapi_value,
    ) -> i32;

    /// Return a pointer to the value array for an attribute, or NULL if absent.
    ///
    /// The returned array is owned by the entry and must not be freed.
    fn slapi_entry_attr_get_valuearray(
        e: *const libc::c_void,
        a: *const c_char,
    ) -> *const *const slapi_value;

    /// Return the first string value of an attribute as a malloc'd copy.
    ///
    /// The caller must free the returned pointer with `libc::free`.
    /// Returns NULL if the attribute is absent.
    fn slapi_entry_attr_get_charptr(e: *const libc::c_void, a: *const c_char) -> *mut c_char;

    /// Return the first integer value of an attribute, or 0 if absent.
    fn slapi_entry_attr_get_int(e: *const libc::c_void, a: *const c_char) -> i32;

    /// Return the first unsigned-long value of an attribute, or 0 if absent.
    fn slapi_entry_attr_get_ulong(e: *const libc::c_void, a: *const c_char) -> libc::c_ulong;

    /// Return the first boolean value of an attribute.
    ///
    /// Returns non-zero if the value is `"on"` or `"true"` (case-insensitive);
    /// 0 if absent or false.
    fn slapi_entry_attr_get_bool(e: *const libc::c_void, a: *const c_char) -> i32;

    /// Replace (or create) an attribute with a single string value.
    ///
    /// DS copies both the attribute name and the value.
    fn slapi_entry_attr_set_charptr(e: *mut libc::c_void, a: *const c_char, value: *const c_char);

    /// Delete an entire attribute from the entry.
    ///
    /// Returns 0 on success; non-zero if the attribute was not present.
    fn slapi_entry_attr_delete(e: *mut libc::c_void, a: *mut c_char) -> i32;

    /// Return non-zero if the attribute has the given string value.
    fn slapi_entry_attr_hasvalue(
        e: *const libc::c_void,
        a: *const c_char,
        value: *const c_char,
    ) -> i32;

    /// Add a string value to an attribute without removing existing values.
    ///
    /// Returns 0 on success.
    fn slapi_entry_add_string(e: *mut libc::c_void, a: *const c_char, value: *const c_char) -> i32;

    /// Deep-copy an entry; the caller is responsible for freeing the result
    /// with `slapi_entry_free`.
    fn slapi_entry_dup(e: *const libc::c_void) -> *mut libc::c_void;

    /// Free an entry previously obtained by `slapi_entry_dup` or
    /// `slapi_search_internal_get_entry`.
    fn slapi_entry_free(e: *mut libc::c_void);

    /// Apply a `LDAPMod **` list to an entry in place.
    ///
    /// Returns an LDAP result code (0 = success).
    fn slapi_entry_apply_mods(e: *const libc::c_void, mods: *const *const libc::c_void) -> i32;

    /// Replace the SDN on an entry.
    fn slapi_entry_set_sdn(e: *const libc::c_void, sdn: *const libc::c_void);

    /// Return the SDN of an entry as a const pointer (no cast needed).
    ///
    /// The returned pointer is borrowed from the entry and must not be freed.
    fn slapi_entry_get_sdn_const(e: *const libc::c_void) -> *const libc::c_void;

    /// Find an attribute in the entry by type name.
    ///
    /// On success writes the attribute pointer into `*attr` and returns 0.
    /// Returns non-zero if the attribute is absent.
    fn slapi_entry_attr_find(
        e: *const libc::c_void,
        type_: *const c_char,
        attr: *mut *mut libc::c_void,
    ) -> i32;

    /// Return the number of values in an attribute.
    ///
    /// Writes the count into `*num_values`.  Returns 0 on success.
    fn slapi_attr_get_numvalues(attr: *const libc::c_void, num_values: *mut i32) -> i32;

    /// Return non-zero if two attribute type names are equivalent per schema.
    fn slapi_attr_types_equivalent(t1: *const c_char, t2: *const c_char) -> i32;
}

/// An owned SLAPI entry.
///
/// Obtained from [`EntryRef::dup`] or [`Search::get_entry`].  The underlying
/// `Slapi_Entry *` is freed with `slapi_entry_free` on drop.
///
/// `OwnedEntry` derefs to [`EntryRef`], so all attribute accessors and
/// mutators are available on it.
///
/// [`Search::get_entry`]: crate::search::Search::get_entry
pub struct OwnedEntry {
    /// Inner borrowed reference sharing all `EntryRef` methods via `Deref`.
    value: EntryRef,
}

impl Drop for OwnedEntry {
    fn drop(&mut self) {
        unsafe { slapi_entry_free(self.value.raw_e.cast_mut()) }
    }
}

impl Deref for OwnedEntry {
    type Target = EntryRef;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl DerefMut for OwnedEntry {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl OwnedEntry {
    /// Construct an `OwnedEntry` from a raw pointer returned by a SLAPI call.
    ///
    /// # Safety
    /// `raw_e` must be a valid, owned `Slapi_Entry *` obtained from a SLAPI
    /// function (e.g. `slapi_entry_dup`, `slapi_search_internal_get_entry`).
    /// After this call, the `OwnedEntry` takes ownership and will free the
    /// entry on drop.
    pub unsafe fn from_raw(raw_e: *mut libc::c_void) -> Self {
        OwnedEntry {
            value: EntryRef {
                raw_e: raw_e.cast_const(),
            },
        }
    }
}

/// A borrowed reference to a SLAPI entry.
///
/// DS owns the underlying `Slapi_Entry *`.  `EntryRef` is valid for the
/// duration of the hook invocation (for entries passed via the pblock) or for
/// the lifetime of the search callback (for entries delivered to a
/// `Search::for_each` / `collect` / `find_first` closure).
///
/// All attribute access is read-only unless you have a `&mut EntryRef`
/// (obtained via `OwnedEntry::deref_mut()`).
pub struct EntryRef {
    /// Raw `*const Slapi_Entry` owned by DS or by the enclosing [`OwnedEntry`].
    raw_e: *const libc::c_void,
}

/*
pub struct Entry {
    value: EntryRef,
}

impl Drop for Entry {
    fn drop(&mut self) {
        ()
    }
}

impl Deref for Entry {
    type Target = EntryRef;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl Entry {
    // Forget about this value, and get a pointer back suitable for providing to directory
    // server to take ownership.
    pub unsafe fn forget(self) -> *mut libc::c_void {
        unimplemented!();
    }
}
*/

impl EntryRef {
    /// Wrap a raw DS entry pointer in an `EntryRef`.
    ///
    /// The caller must ensure the pointer remains valid for the lifetime of the
    /// returned `EntryRef`.
    #[must_use]
    pub fn new(raw_e: *const libc::c_void) -> Self {
        EntryRef { raw_e }
    }

    /// Return the DN of this entry as a borrowed [`SdnRef`].
    ///
    /// Calls `slapi_entry_get_sdn`.  The returned `SdnRef` borrows the
    /// entry's SDN and is valid for the entry's lifetime.
    #[must_use]
    pub fn get_sdnref(&self) -> SdnRef {
        let sdn_ptr = unsafe { slapi_entry_get_sdn(self.raw_e) };
        SdnRef::new(sdn_ptr)
    }

    /// Return the clear-text password stashed by DS's internal password
    /// infrastructure (`slapi_pw_set_entry_ext`), or `None` if absent.
    ///
    /// Calls `slapi_pw_get_entry_ext`.  The returned [`ValueArrayRef`] borrows
    /// DS-managed memory and is valid for this entry's lifetime.  The caller
    /// must not free the returned values.
    #[must_use]
    pub fn get_password_ext(&self) -> Option<ValueArrayRef> {
        let mut vals: *const *const libc::c_void = std::ptr::null();
        // SAFETY: self.raw_e is a valid DS-managed Slapi_Entry* for the
        // duration of this call.  slapi_pw_get_entry_ext writes the borrowed
        // pointer to *vals; the caller must not free those values.
        let rc = unsafe { ffi::slapi_pw_get_entry_ext(self.raw_e, &mut vals) };
        if rc == 0 && !vals.is_null() {
            Some(ValueArrayRef::new(vals.cast::<libc::c_void>()))
        } else {
            None
        }
    }

    /// Return the raw value array for an attribute, or `None` if absent.
    ///
    /// The returned [`ValueArrayRef`] borrows the entry's internal array and
    /// is valid for the entry's lifetime.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn get_attr(&self, name: &str) -> Option<ValueArrayRef> {
        let cname = CString::new(name).expect("invalid attr name");
        let va = unsafe { slapi_entry_attr_get_valuearray(self.raw_e, cname.as_ptr()) };

        if va.is_null() {
            None
        } else {
            Some(ValueArrayRef::new(va.cast::<libc::c_void>()))
        }
    }

    /// Return `true` if the entry has the named attribute (with at least one value).
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn contains_attr(&self, name: &str) -> bool {
        let cname = CString::new(name).expect("invalid attr name");
        let va = unsafe { slapi_entry_attr_get_valuearray(self.raw_e, cname.as_ptr()) };

        // If it's null, it's not present, so flip the logic.
        !va.is_null()
    }

    /// Add a [`ValueRef`] to an attribute.
    ///
    /// Calls `slapi_entry_add_value`, which copies the value into the entry.
    /// Does not remove existing values for the attribute.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    pub fn add_value(&mut self, a: &str, v: &ValueRef) {
        // turn the attr to a c string.
        // TODO FIX
        let attr_name = CString::new(a).expect("Invalid attribute name");
        // Get the raw ptr.
        let raw_value_ref = unsafe { v.as_ptr() };
        // We ignore the return because it always returns 0.
        let _ = unsafe {
            // By default, this clones.
            slapi_entry_add_value(self.raw_e, attr_name.as_ptr(), raw_value_ref)
        };
    }

    /// Get the first string value of an attribute as an owned `String`.
    ///
    /// Calls `slapi_entry_attr_get_charptr`, which returns a malloc'd copy.
    /// The binding layer frees it with `libc::free` before returning the
    /// `String`.  Returns `None` if the attribute is absent or the value is
    /// not valid UTF-8.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    pub fn get_attr_charptr(&self, a: &str) -> Option<String> {
        let cname = CString::new(a).expect("invalid attr name");
        let ptr = unsafe { slapi_entry_attr_get_charptr(self.raw_e, cname.as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let s = unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_str()
            .ok()
            .map(str::to_owned);
        unsafe { libc::free(ptr.cast::<libc::c_void>()) };
        s
    }

    /// Get the first integer value of an attribute.
    ///
    /// Returns `0` if the attribute is absent.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn get_attr_int(&self, a: &str) -> i32 {
        let cname = CString::new(a).expect("invalid attr name");
        unsafe { slapi_entry_attr_get_int(self.raw_e, cname.as_ptr()) }
    }

    /// Get the first unsigned-long value of an attribute.
    ///
    /// Returns `0` if the attribute is absent.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn get_attr_ulong(&self, a: &str) -> u64 {
        let cname = CString::new(a).expect("invalid attr name");
        unsafe { slapi_entry_attr_get_ulong(self.raw_e, cname.as_ptr()) as u64 }
    }

    /// Get the first boolean value of an attribute.
    ///
    /// Returns `false` if the attribute is absent or its value is not `"on"`
    /// or `"true"` (comparison is case-insensitive).
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn get_attr_bool(&self, a: &str) -> bool {
        let cname = CString::new(a).expect("invalid attr name");
        unsafe { slapi_entry_attr_get_bool(self.raw_e, cname.as_ptr()) != 0 }
    }

    /// Replace (or create) an attribute with a single string value.
    ///
    /// Calls `slapi_entry_attr_set_charptr`.  DS copies both the attribute
    /// name and the value.  Any existing values for the attribute are removed.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    pub fn set_attr_charptr(&mut self, a: &str, value: &str) {
        let cname = CString::new(a).expect("invalid attr name");
        let cvalue = CString::new(value).expect("invalid attr value");
        unsafe {
            slapi_entry_attr_set_charptr(self.raw_e.cast_mut(), cname.as_ptr(), cvalue.as_ptr());
        }
    }

    /// Replace all values of an attribute with the provided [`ValueArray`].
    ///
    /// Calls `slapi_entry_attr_replace_sv`.  DS takes ownership of the value
    /// array; the [`ValueArray`] is consumed and must not be used afterwards.
    /// Any existing values for the attribute are discarded by DS.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    pub fn replace_attr_values(&mut self, a: &str, values: ValueArray) {
        let cname = CString::new(a).expect("invalid attr name");
        // SAFETY: take_ownership() leaks the null-terminated Slapi_Value** array
        // into a raw pointer that DS now owns and will free.  The const→mut cast
        // is sound because the SLAPI C ABI requires Slapi_Value** but DS does
        // not write back through that pointer.
        unsafe {
            let raw = values.take_ownership() as *mut *mut libc::c_void;
            ffi::slapi_entry_attr_replace_sv(self.raw_e.cast_mut(), cname.as_ptr(), raw);
        }
    }

    /// Set an attribute to a single long-integer value, replacing any existing values.
    ///
    /// Calls `slapi_entry_attr_set_long`.  DS stores the decimal string
    /// representation of `val`.  Used e.g. to set `sambaPwdLastset`.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    pub fn set_attr_long(&mut self, a: &str, val: i64) {
        let cname = CString::new(a).expect("invalid attr name");
        // SAFETY: self.raw_e is a valid DS-managed Slapi_Entry* for the duration
        // of the current hook invocation; cname is a valid, NUL-terminated C string.
        unsafe {
            ffi::slapi_entry_attr_set_long(
                self.raw_e.cast_mut(),
                cname.as_ptr(),
                val as libc::c_long,
            );
        }
    }

    /// Delete an entire attribute from the entry.
    ///
    /// Returns `0` on success, non-zero if the attribute was not present.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    pub fn delete_attr(&mut self, a: &str) -> i32 {
        let cname = CString::new(a).expect("invalid attr name");
        unsafe { slapi_entry_attr_delete(self.raw_e.cast_mut(), cname.as_ptr().cast_mut()) }
    }

    /// Add a string value to an attribute.
    ///
    /// Calls `slapi_entry_add_string`.  Does not remove existing values for
    /// the attribute.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::GenericFailure)` if the underlying SLAPI call fails.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    pub fn add_string(&mut self, a: &str, value: &str) -> Result<(), PluginError> {
        let cname = CString::new(a).expect("invalid attr name");
        let cvalue = CString::new(value).expect("invalid attr value");
        let rc = unsafe {
            slapi_entry_add_string(self.raw_e.cast_mut(), cname.as_ptr(), cvalue.as_ptr())
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(PluginError::GenericFailure)
        }
    }

    /// Return `true` if the attribute has the given string value.
    ///
    /// Calls `slapi_entry_attr_hasvalue`.  Comparison is case-insensitive
    /// per the attribute's syntax.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn attr_has_value(&self, a: &str, value: &str) -> bool {
        let cname = CString::new(a).expect("invalid attr name");
        let cvalue = CString::new(value).expect("invalid attr value");
        unsafe { slapi_entry_attr_hasvalue(self.raw_e, cname.as_ptr(), cvalue.as_ptr()) != 0 }
    }

    /// Deep-copy this entry, returning an [`OwnedEntry`] owned by the caller.
    ///
    /// Calls `slapi_entry_dup`.  The original entry is unchanged.
    #[must_use]
    pub fn dup(&self) -> OwnedEntry {
        let raw = unsafe { slapi_entry_dup(self.raw_e) };
        OwnedEntry {
            value: EntryRef {
                raw_e: raw.cast_const(),
            },
        }
    }

    /// Apply a raw `LDAPMod **` modification list to this entry in place.
    ///
    /// Returns the LDAP result code (0 = success).
    ///
    /// # Safety
    /// `mods` must be a valid, null-terminated array of `LDAPMod *` pointers.
    pub unsafe fn apply_mods_raw(&mut self, mods: *const *const libc::c_void) -> i32 {
        slapi_entry_apply_mods(self.raw_e, mods)
    }

    /// Replace the SDN of this entry.
    ///
    /// Calls `slapi_entry_set_sdn`.  DS copies the SDN into the entry.
    pub fn set_sdn(&mut self, sdn: &SdnRef) {
        unsafe { slapi_entry_set_sdn(self.raw_e, sdn.as_ptr()) }
    }

    /// Return the raw const SDN pointer for this entry.
    ///
    /// The returned pointer is borrowed from the entry and valid for its
    /// lifetime.
    #[must_use]
    pub fn get_sdn_const_raw(&self) -> *const libc::c_void {
        unsafe { slapi_entry_get_sdn_const(self.raw_e) }
    }

    /// Return the number of values for the named attribute.
    ///
    /// Returns `0` if the attribute is absent.  Uses `slapi_entry_attr_find`
    /// and `slapi_attr_get_numvalues`.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn attr_numvalues(&self, a: &str) -> i32 {
        let cname = CString::new(a).expect("invalid attr name");
        let mut attr: *mut libc::c_void = std::ptr::null_mut();
        let rc = unsafe { slapi_entry_attr_find(self.raw_e, cname.as_ptr(), &mut attr) };
        if rc != 0 || attr.is_null() {
            return 0;
        }
        let mut count = 0_i32;
        unsafe { slapi_attr_get_numvalues(attr.cast_const(), &mut count) };
        count
    }

    /// Return the raw `*const Slapi_Entry` pointer.
    ///
    /// Valid for the lifetime of this `EntryRef` (or its parent [`OwnedEntry`]).
    #[must_use]
    pub fn as_ptr(&self) -> *const libc::c_void {
        self.raw_e
    }

    /// Get all string values of an attribute as a `Vec<String>`.
    ///
    /// Calls `slapi_entry_attr_get_charray` (from [`crate::ffi`]) and then
    /// frees the returned array with `slapi_ch_array_free`.
    /// Returns an empty `Vec` if the attribute is absent.
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn get_attr_strings(&self, a: &str) -> Vec<String> {
        let cname = CString::new(a).expect("invalid attr name");
        let vals = unsafe { ffi::slapi_entry_attr_get_charray(self.raw_e, cname.as_ptr()) };
        if vals.is_null() {
            return Vec::new();
        }
        let mut result = Vec::new();
        let mut i = 0usize;
        unsafe {
            loop {
                let p = *vals.add(i);
                if p.is_null() {
                    break;
                }
                if let Ok(s) = std::ffi::CStr::from_ptr(p).to_str() {
                    result.push(s.to_owned());
                }
                i += 1;
            }
            ffi::slapi_ch_array_free(vals);
        }
        result
    }

    /// Return `true` if the entry has the given `objectClass` value.
    #[must_use]
    pub fn has_objectclass(&self, cls: &str) -> bool {
        self.attr_has_value("objectClass", cls)
    }

    /// Return all `objectClass` values for this entry.
    #[must_use]
    pub fn get_objectclasses(&self) -> Vec<String> {
        self.get_attr_strings("objectClass")
    }

    /// Get the first signed 64-bit integer value of an attribute.
    ///
    /// Returns `0` if the attribute is absent.  Calls
    /// `slapi_entry_attr_get_longlong` (from [`crate::ffi`]).
    ///
    /// # Panics
    ///
    /// Panics if the attribute name contains an interior NUL byte.
    #[must_use]
    pub fn get_attr_longlong(&self, a: &str) -> i64 {
        let cname = CString::new(a).expect("invalid attr name");
        unsafe { ffi::slapi_entry_attr_get_longlong(self.raw_e, cname.as_ptr()) as i64 }
    }

    /// Fetch a virtual (or real) attribute by name.
    ///
    /// Calls `slapi_vattr_values_get` with `SLAPI_VIRTUALATTRS_REQUEST_POINTERS`.
    /// Returns `Some(VirtualAttr)` if the attribute is present and non-empty;
    /// `None` otherwise.  The returned [`VirtualAttr`] frees the value set on
    /// drop via `slapi_vattr_values_free`.
    #[must_use]
    pub fn get_vattr(&self, a: &str) -> Option<VirtualAttr> {
        let cname = CString::new(a).ok()?;
        let mut values: *mut libc::c_void = std::ptr::null_mut();
        let mut disposition: i32 = 0;
        let mut actual_type_name: *mut libc::c_char = std::ptr::null_mut();
        let mut buffer_flags: i32 = 0;

        let rc = unsafe {
            ffi::slapi_vattr_values_get(
                self.raw_e,
                cname.as_ptr(),
                &mut values,
                &mut disposition,
                &mut actual_type_name,
                SLAPI_VIRTUALATTRS_REQUEST_POINTERS,
                &mut buffer_flags,
            )
        };

        if rc == 0 && !values.is_null() {
            Some(VirtualAttr {
                values,
                actual_type_name,
                buffer_flags,
            })
        } else {
            None
        }
    }
}

/// Return `true` if two attribute type names are equivalent according to the schema.
///
/// Calls `slapi_attr_types_equivalent`.  For example, `"cn"` and
/// `"commonName"` are equivalent because they are the same schema type.
///
/// # Panics
///
/// Panics if the attribute name contains an interior NUL byte.
#[must_use]
pub fn attr_types_equivalent(t1: &str, t2: &str) -> bool {
    let c1 = CString::new(t1).expect("invalid attr name");
    let c2 = CString::new(t2).expect("invalid attr name");
    unsafe { slapi_attr_types_equivalent(c1.as_ptr(), c2.as_ptr()) != 0 }
}

// ── VirtualAttr ────────────────────────────────────────────────────────────

/// `SLAPI_VIRTUALATTRS_REQUEST_POINTERS` flag for `slapi_vattr_values_get`.
///
/// Requests that DS return pointers into its internal structures rather than
/// copying values, improving performance at the cost of a shorter lifetime.
const SLAPI_VIRTUALATTRS_REQUEST_POINTERS: i32 = 0x01;

/// RAII wrapper for virtual attribute values from `slapi_vattr_values_get`.
///
/// Obtained via [`EntryRef::get_vattr`].  The value set is freed automatically
/// on drop via `slapi_vattr_values_free`.
pub struct VirtualAttr {
    /// `Slapi_ValueSet *` returned by `slapi_vattr_values_get`.
    values: *mut libc::c_void,
    /// Actual attribute type name returned by `slapi_vattr_values_get`.
    /// May be freed by `slapi_vattr_values_free` depending on `buffer_flags`.
    actual_type_name: *mut libc::c_char,
    /// Flags returned by `slapi_vattr_values_get`; passed back to
    /// `slapi_vattr_values_free` so it knows which allocations to release.
    buffer_flags: i32,
}

impl Drop for VirtualAttr {
    fn drop(&mut self) {
        if !self.values.is_null() {
            unsafe {
                ffi::slapi_vattr_values_free(
                    &mut self.values,
                    &mut self.actual_type_name,
                    self.buffer_flags,
                );
            }
        }
    }
}

impl VirtualAttr {
    /// Return the first value as an owned `String`, or `None`.
    ///
    /// Uses `slapi_valueset_first_value` to retrieve the first `Slapi_Value`
    /// and `slapi_value_get_string` to convert it to a C string.  Returns
    /// `None` if the value set is empty or the value is not valid UTF-8.
    pub fn first_string(&self) -> Option<String> {
        unsafe {
            let mut sv: *mut libc::c_void = std::ptr::null_mut();
            let rc = ffi::slapi_valueset_first_value(self.values, &mut sv);
            if rc == -1 || sv.is_null() {
                return None;
            }
            let ptr = ffi::slapi_value_get_string(sv.cast_const());
            if ptr.is_null() {
                return None;
            }
            std::ffi::CStr::from_ptr(ptr)
                .to_str()
                .ok()
                .map(str::to_owned)
        }
    }
}
