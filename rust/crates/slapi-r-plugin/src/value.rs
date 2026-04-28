//! SLAPI value types: [`Value`], [`ValueRef`], [`ValueArray`], [`ValueArrayRef`].
//!
//! DS stores attribute values as `Slapi_Value` structs containing a BER value
//! (`struct berval`) plus some DS metadata fields.  This module provides safe
//! Rust wrappers around those structs.
//!
//! # Ownership model
//!
//! | Type | Ownership | Drop behaviour |
//! |------|-----------|----------------|
//! | [`Value`] | Owned | `slapi_value_free` on drop |
//! | [`ValueRef`] | Borrowed (DS or [`ValueArray`] owns the memory) | No drop action |
//! | [`ValueArray`] | Owned (heap-allocated `Vec`) | `slapi_value_free` per element |
//! | [`ValueArrayRef`] | Borrowed (DS owns the memory) | No drop action |
//!
//! `Value` derefs to `ValueRef`, and `ValueArray` derefs to `ValueArrayRef`.
//! `ValueRef` derefs to [`BerValRef`], exposing `as_bytes`, `to_utf8_string`,
//! and similar byte-level accessors.
//!
//! [`BerValRef`]: crate::ber::BerValRef

use crate::ber::{ol_berval, BerValRef, OwnedBerVal};
use crate::dn::Sdn;
use crate::ffi;
use std::convert::TryFrom;
use std::iter::once;
use std::iter::FromIterator;
use std::mem;
use std::ops::Deref;
use std::ptr;

extern "C" {
    /// Free a `Slapi_Value *` previously allocated by SLAPI.
    ///
    /// Accepts a pointer-to-pointer so it can set the caller's pointer to NULL.
    fn slapi_value_free(v: *mut *mut libc::c_void);
}

/// The `Slapi_Value` struct layout as defined in `slap.h`.
///
/// `pub(crate)` because external code uses the safe wrapper types instead.
#[repr(C)]
/// From ./ldap/servers/slapd/slap.h
pub struct slapi_value {
    /// The underlying BER-encoded value (length + data pointer).
    bv: ol_berval,
    /// DS-internal CSN set pointer (opaque to plugins).
    v_csnset: *const libc::c_void,
    /// DS-internal value flags.
    v_flags: u32,
}

/// Iterator over the values in a [`ValueArrayRef`].
///
/// Advances through the null-terminated `*const *const slapi_value` array,
/// yielding a [`ValueRef`] for each non-null element.
pub struct ValueArrayRefIter<'a> {
    /// Current index into the pointer array.
    idx: isize,
    /// Reference to the array being iterated.
    va_ref: &'a ValueArrayRef,
}

impl Iterator for ValueArrayRefIter<'_> {
    type Item = ValueRef;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        // So long as va_ref.raw_slapi_val + offset != NULL, continue.
        // this is so wildly unsafe, but you know, that's just daily life of C anyway ...
        unsafe {
            let n_ptr: *const slapi_value = *(self.va_ref.raw_slapi_val.offset(self.idx));
            if n_ptr.is_null() {
                None
            } else {
                // Advance the iter.
                self.idx += 1;
                let raw_berval: *const ol_berval = std::ptr::addr_of!((*n_ptr).bv);
                Some(ValueRef {
                    raw_slapi_val: n_ptr,
                    bvr: BerValRef { raw_berval },
                })
            }
        }
    }
}

/// A borrowed reference to a DS-owned null-terminated `Slapi_Value *` array.
///
/// Obtained from [`EntryRef::get_attr`].  The array is owned by DS and valid
/// for the entry's lifetime.  Use [`iter`] to iterate over the values or
/// [`first`] to read the first value.
///
/// [`EntryRef::get_attr`]: crate::entry::EntryRef::get_attr
/// [`iter`]: ValueArrayRef::iter
/// [`first`]: ValueArrayRef::first
pub struct ValueArrayRef {
    /// Null-terminated `*const *const slapi_value` owned by DS.
    raw_slapi_val: *const *const slapi_value,
}

impl ValueArrayRef {
    /// Wrap a raw DS value array pointer in a `ValueArrayRef`.
    ///
    /// The pointer must point to a null-terminated `*const slapi_value` array
    /// valid for the lifetime of this `ValueArrayRef`.
    #[must_use]
    pub fn new(raw_slapi_val: *const libc::c_void) -> Self {
        let raw_slapi_val = raw_slapi_val.cast::<*const slapi_value>();
        ValueArrayRef { raw_slapi_val }
    }

    /// Return an iterator over the values in this array.
    #[must_use]
    pub fn iter(&self) -> ValueArrayRefIter<'_> {
        ValueArrayRefIter {
            idx: 0,
            va_ref: self,
        }
    }

    /// Return the first value, or `None` if the array is empty.
    #[must_use]
    pub fn first(&self) -> Option<ValueRef> {
        self.iter().next()
    }

    /// Return `true` if `pw` matches any value in this array.
    ///
    /// Constructs a temporary `Slapi_Value` from the byte slice and delegates
    /// to `slapi_pw_find_sv`.  Typically used to verify an old password against
    /// the clear-text stash set by DS's internal password infrastructure.
    #[must_use]
    pub fn contains_password(&self, pw: &[u8]) -> bool {
        let bv = OwnedBerVal::from_bytes(pw);
        // SAFETY: slapi_value_new_berval copies the berval content into a new
        // Slapi_Value*; Value::from_raw takes ownership and frees it on drop.
        let val = unsafe { Value::from_raw(ffi::slapi_value_new_berval(bv.as_ptr())) };
        // SAFETY: self.raw_slapi_val is a valid DS-managed null-terminated
        // Slapi_Value** for the entry's lifetime.  val.as_ptr() is live for
        // the duration of this call.  slapi_pw_find_sv does not retain either
        // pointer.
        unsafe {
            ffi::slapi_pw_find_sv(
                self.raw_slapi_val.cast::<*const libc::c_void>(),
                val.as_ptr().cast::<libc::c_void>(),
            ) == 0
        }
    }
}

impl<'a> IntoIterator for &'a ValueArrayRef {
    type Item = ValueRef;
    type IntoIter = ValueArrayRefIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// An owned, null-terminated array of `Slapi_Value *` pointers.
///
/// Created by collecting [`Value`] items via `FromIterator<Value>`.  Passed
/// to [`SlapiMods::append`] to attach values to a modification.
///
/// Each element is freed with `slapi_value_free` in the `Drop` implementation.
/// `ValueArray` derefs to [`ValueArrayRef`] for read-only iteration.
///
/// [`SlapiMods::append`]: crate::modify::SlapiMods::append
pub struct ValueArray {
    /// Heap-allocated null-terminated `*mut slapi_value` pointer array.
    data: Vec<*mut slapi_value>,
    /// Borrowed view over `data` used for iteration via `Deref`.
    vrf: ValueArrayRef,
}

impl Deref for ValueArray {
    type Target = ValueArrayRef;

    fn deref(&self) -> &Self::Target {
        &self.vrf
    }
}

impl ValueArray {
    /// Transfer ownership of the inner value array to the SLAPI framework.
    ///
    /// Swaps the internal `Vec` for an empty one, boxes and leaks the original
    /// into a raw pointer, then returns it.  After this call SLAPI is
    /// responsible for freeing the returned pointer.  The `ValueArray` must
    /// not be used afterwards (its `Drop` will see an empty `data` vec).
    ///
    /// # Safety
    /// After this call SLAPI is responsible for freeing the returned pointer.
    /// The `ValueArray` must not be used afterwards.
    #[must_use]
    pub unsafe fn take_ownership(mut self) -> *const *const slapi_value {
        let mut vs = Vec::new();
        mem::swap(&mut self.data, &mut vs);
        let bs = vs.into_boxed_slice();
        Box::leak(bs).as_ptr().cast::<*const slapi_value>()
    }

    /// Return the raw `*const *const slapi_value` pointer to the value array.
    ///
    /// Valid for the lifetime of this `ValueArray`.
    #[must_use]
    pub fn as_ptr(&self) -> *const *const slapi_value {
        self.data.as_ptr().cast::<*const slapi_value>()
    }

    /// Build a `ValueArray` from an iterator of string slices.
    ///
    /// Each string is copied into DS-managed memory via `slapi_value_new_string`.
    pub fn from_strings<'a>(strings: impl Iterator<Item = &'a str>) -> Self {
        strings
            .map(|s| {
                let c = std::ffi::CString::new(s).unwrap_or_default();
                // SAFETY: slapi_value_new_string copies `c` into DS-managed
                // memory and returns a valid non-null Slapi_Value*.
                // Value::from_raw takes ownership of the pointer.
                unsafe { Value::from_raw(ffi::slapi_value_new_string(c.as_ptr())) }
            })
            .collect()
    }
}

impl FromIterator<Value> for ValueArray {
    /// Build a `ValueArray` from an iterator of owned [`Value`] items.
    ///
    /// Each `Value` is consumed by calling `take_ownership`, transferring its
    /// `slapi_value *` into the array.  A null terminator is appended.
    fn from_iter<I: IntoIterator<Item = Value>>(iter: I) -> Self {
        let data: Vec<*mut slapi_value> = iter
            .into_iter()
            .map(|v| unsafe { v.take_ownership() })
            .chain(once(ptr::null_mut()))
            .collect();
        let vrf = ValueArrayRef {
            raw_slapi_val: data.as_ptr().cast::<*const slapi_value>(),
        };
        ValueArray { data, vrf }
    }
}

impl Drop for ValueArray {
    /// Free each non-null `slapi_value *` in the array.
    fn drop(&mut self) {
        self.data.drain(0..).for_each(|mut v| unsafe {
            slapi_value_free(std::ptr::addr_of_mut!(v).cast::<*mut libc::c_void>());
        });
    }
}

/// A borrowed reference to a single DS `Slapi_Value`.
///
/// Derefs to [`BerValRef`], exposing byte-level and string conversion methods.
/// Created from a [`ValueArrayRefIter`] or directly via [`ValueRef::new`].
#[derive(Debug)]
pub struct ValueRef {
    /// Raw `*const slapi_value` owned by DS or by the parent [`ValueArray`].
    raw_slapi_val: *const slapi_value,
    /// Borrowed BER value pointing into `raw_slapi_val.bv`.
    bvr: BerValRef,
}

impl ValueRef {
    /// Return the raw `*const slapi_value` pointer.
    ///
    /// # Safety
    /// The returned pointer may outlive the `ValueRef` if the caller retains
    /// it beyond the `ValueRef`'s lifetime.  Use with care.
    pub(crate) unsafe fn as_ptr(&self) -> *const slapi_value {
        // This is unsafe as the *const may outlive the value ref.
        self.raw_slapi_val
    }
}

/// An owned SLAPI value.
///
/// Owns a `slapi_value *` and frees it with `slapi_value_free` on drop.
/// Derefs to [`ValueRef`], which in turn derefs to [`BerValRef`].
pub struct Value {
    /// Inner borrowed reference sharing all `ValueRef` and `BerValRef` methods.
    value: ValueRef,
}

impl Value {
    /// Wrap a raw `Slapi_Value *` as an owned `Value`.
    ///
    /// Transfers ownership: the returned `Value` will call `slapi_value_free`
    /// on `ptr` when dropped.
    ///
    /// # Safety
    /// `ptr` must be a valid, non-null `Slapi_Value *` returned by a SLAPI
    /// allocator such as `slapi_value_new_string` or `slapi_value_new_berval`.
    /// After this call the `Value` owns the pointer; the caller must not free it.
    pub unsafe fn from_raw(ptr: *mut libc::c_void) -> Self {
        Value {
            value: ValueRef::new(ptr.cast_const()),
        }
    }

    /// Transfer ownership of the inner `slapi_value` to the SLAPI framework.
    ///
    /// Swaps the internal pointer for null and returns the original pointer.
    /// The `Drop` implementation will see a null pointer and skip the free.
    ///
    /// # Safety
    /// After this call SLAPI is responsible for freeing the returned pointer.
    /// The `Value` must not be used afterwards.
    #[must_use]
    pub unsafe fn take_ownership(mut self) -> *mut slapi_value {
        let mut n_ptr = ptr::null();
        mem::swap(&mut self.value.raw_slapi_val, &mut n_ptr);
        n_ptr.cast_mut()
        // Now drop will run and not care.
    }
}

impl Drop for Value {
    /// Free the owned `slapi_value *` if it is not null.
    fn drop(&mut self) {
        if !self.value.raw_slapi_val.is_null() {
            // free it
            unsafe {
                slapi_value_free(std::ptr::addr_of_mut!(self.value.raw_slapi_val).cast::<*mut libc::c_void>());
            }
        }
    }
}

impl Deref for Value {
    type Target = ValueRef;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl ValueRef {
    /// Wrap a raw DS `Slapi_Value *` in a `ValueRef`.
    ///
    /// Sets up the [`BerValRef`] pointing into the value's `bv` field.  The
    /// pointer must remain valid for the lifetime of this `ValueRef`.
    #[must_use]
    pub fn new(raw_slapi_val: *const libc::c_void) -> Self {
        let raw_slapi_val = raw_slapi_val.cast::<slapi_value>();
        let raw_berval: *const ol_berval = unsafe { std::ptr::addr_of!((*raw_slapi_val).bv) };
        ValueRef {
            raw_slapi_val,
            bvr: BerValRef { raw_berval },
        }
    }
}

impl TryFrom<&ValueRef> for String {
    type Error = ();

    /// Attempt to decode a `ValueRef`'s bytes as a UTF-8 string.
    ///
    /// Delegates to [`BerValRef::to_utf8_string`].  Returns `Err(())` on
    /// failure.
    fn try_from(value: &ValueRef) -> Result<Self, Self::Error> {
        value.bvr.to_utf8_string().ok_or(())
    }
}

impl TryFrom<&ValueRef> for Sdn {
    type Error = ();

    /// Attempt to interpret a `ValueRef`'s bytes as an LDAP DN and create an [`Sdn`].
    ///
    /// Goes through `CString` first (via `BerValRef::to_cstring`) because
    /// BER values may not have a trailing NUL but `Sdn::from` expects one.
    /// Returns `Err(())` if the bytes are not a valid NUL-free C string.
    fn try_from(value: &ValueRef) -> Result<Self, Self::Error> {
        // We need to do a middle step of moving through a cstring as
        // bervals may not always have a trailing NULL, and sdn expects one.
        let cdn = value.bvr.to_cstring().ok_or(())?;
        Ok(cdn.as_c_str().into())
    }
}

impl AsRef<ValueRef> for ValueRef {
    fn as_ref(&self) -> &ValueRef {
        self
    }
}

impl Deref for ValueRef {
    type Target = BerValRef;

    /// Deref to the underlying [`BerValRef`] for byte-level access.
    fn deref(&self) -> &Self::Target {
        &self.bvr
    }
}
