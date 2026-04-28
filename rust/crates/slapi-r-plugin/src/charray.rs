//! Null-terminated C string array (`char **`) builder.
//!
//! SLAPI APIs that accept lists of attribute names or OIDs expect a
//! null-terminated `*const *const c_char` array.  [`Charray`] converts a Rust
//! `&[&str]` into that form, keeping the `CString` allocations alive for the
//! lifetime of the `Charray`.

use crate::error::PluginError;
use std::ffi::CString;
use std::iter::once;
use std::os::raw::c_char;
use std::ptr;

/// A null-terminated C string array (`char **`) built from a Rust `&[&str]`.
///
/// Both the `CString` allocations (`_pin`) and the pointer array (`charray`)
/// are owned by this struct.  The pointer array is guaranteed to be
/// null-terminated.  The `CString`s are pinned so that the pointers in
/// `charray` remain valid for the lifetime of this `Charray`.
///
/// Obtain the raw pointer with [`as_ptr`] and pass it to SLAPI APIs that
/// expect a `*const *const c_char`.
///
/// [`as_ptr`]: Charray::as_ptr
pub struct Charray {
    /// Owned `CString` allocations; kept alive to ensure `charray` pointers remain valid.
    _pin: Vec<CString>,
    /// Null-terminated array of pointers into `_pin`'s buffers.
    charray: Vec<*const c_char>,
}

impl Charray {
    /// Build a `Charray` from a slice of `&str` values.
    ///
    /// Converts each string to a `CString`.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::MissingValue)` if any string contains an
    /// interior NUL byte (which would be invalid in a C string).
    pub fn new(input: &[&str]) -> Result<Self, PluginError> {
        let pin: Result<Vec<_>, PluginError> = input
            .iter()
            .map(|s| CString::new(*s).map_err(|_e| PluginError::MissingValue))
            .collect();

        let pin = pin?;

        let charray: Vec<_> = pin
            .iter()
            .map(|s| s.as_ptr())
            .chain(once(ptr::null()))
            .collect();

        Ok(Charray { _pin: pin, charray })
    }

    /// Return a raw `*const *const c_char` pointer to the null-terminated array.
    ///
    /// Valid for the lifetime of this `Charray`.
    #[must_use]
    pub fn as_ptr(&self) -> *const *const c_char {
        self.charray.as_ptr()
    }
}
