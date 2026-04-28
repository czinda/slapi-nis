//! BER value types: [`OwnedBerVal`] and [`BerValRef`].
//!
//! LDAP extended operations and many SLAPI APIs use BER-encoded values
//! (`struct berval`) to carry arbitrary binary data.  This module provides
//! two Rust wrappers around that structure:
//!
//! | Type | Ownership | Purpose |
//! |------|-----------|---------|
//! | [`OwnedBerVal`] | Borrows a `&[u8]` slice | Build a `berval` from Rust data to pass to SLAPI |
//! | [`BerValRef`] | Borrowed (DS owns the memory) | Read a `berval` returned by DS |

#[cfg(not(feature = "test_log_direct"))]
use crate::log::{log_error, ErrorLevel};

use libc;
use std::ffi::CString;
// use std::ptr;
use std::slice;

/// The `struct berval` layout as defined by `OpenLDAP` / 389-ds.
///
/// `pub(crate)` because external code should use [`OwnedBerVal`] or
/// [`BerValRef`] rather than this raw struct.
#[repr(C)]
pub(crate) struct ol_berval {
    /// Length of the BER value in bytes.
    pub len: usize,
    /// Pointer to the raw BER bytes; may or may not be NUL-terminated.
    pub data: *const u8,
}

/// An owned berval for passing to SLAPI FFI functions that expect a
/// `struct berval *` (e.g. `slapi_mod_add_value`).
///
/// **Note**: despite the name, `OwnedBerVal` does *not* own the data bytes —
/// it borrows a `&[u8]` slice.  The caller must ensure the referenced bytes
/// outlive this struct.  "Owned" refers to the `ol_berval` header structure
/// itself being stack-allocated in Rust rather than coming from DS.
#[repr(C)]
pub struct OwnedBerVal {
    /// Number of bytes in `data`.
    len: usize,
    /// Pointer to the borrowed byte slice.
    data: *const u8,
}

impl OwnedBerVal {
    /// Create an `OwnedBerVal` referencing the given byte slice.
    ///
    /// The `OwnedBerVal` stores a pointer into `data`; the slice must outlive
    /// the `OwnedBerVal`.
    #[must_use]
    pub fn from_bytes(data: &[u8]) -> Self {
        OwnedBerVal {
            len: data.len(),
            data: data.as_ptr(),
        }
    }

    /// Return a raw pointer suitable for passing to SLAPI FFI functions.
    ///
    /// The pointer points to `self` and is valid for the lifetime of this
    /// `OwnedBerVal`.
    #[must_use]
    pub fn as_ptr(&self) -> *const libc::c_void {
        (self as *const Self).cast::<libc::c_void>()
    }
}

/// A borrowed reference to a DS-managed `struct berval`.
///
/// Obtained from [`PblockRef::get_extop_req_value`] or similar pblock getters.
/// The underlying `ol_berval` is owned by DS and valid for the duration of the
/// hook invocation.
///
/// [`PblockRef::get_extop_req_value`]: crate::pblock::PblockRef::get_extop_req_value
#[derive(Debug)]
pub struct BerValRef {
    /// Raw pointer to the DS-managed `struct berval`.
    pub(crate) raw_berval: *const ol_berval,
}

impl BerValRef {
    /// Wrap a raw DS berval pointer in a `BerValRef`.
    ///
    /// Casts the opaque `*const c_void` to the concrete `*const ol_berval`
    /// layout.  The pointer must remain valid for the lifetime of this
    /// `BerValRef`.
    #[must_use]
    pub fn new(raw_berval: *const libc::c_void) -> Self {
        // so we retype this
        let raw_berval = raw_berval.cast::<ol_berval>();
        BerValRef { raw_berval }
    }

    /// Return the raw `*const ol_berval` pointer as a `*const c_void`.
    ///
    /// Suitable for passing back to SLAPI FFI functions that accept
    /// `struct berval *`.
    #[must_use]
    pub fn as_ptr(&self) -> *const libc::c_void {
        self.raw_berval.cast::<libc::c_void>()
    }

    /// Return the raw bytes of this berval as a slice.
    ///
    /// The returned slice borrows from the DS-managed berval structure and is
    /// valid for the lifetime of `self`.  Returns an empty slice if `data` is
    /// null or `len` is zero.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            let len = (*self.raw_berval).len;
            let data = (*self.raw_berval).data;
            if data.is_null() || len == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(data, len)
            }
        }
    }

    /// Convert the berval bytes to a [`CString`].
    ///
    /// Handles the common DS convention where a berval may carry a trailing NUL
    /// byte that `CString::new` would reject.  The method retries with `len - 1`
    /// bytes if the first attempt fails and `len > 1`.
    ///
    /// Returns `None` and logs at `Trace` level if the conversion fails (e.g.
    /// the data contains an interior NUL that is not the trailing one).
    pub(crate) fn to_cstring(&self) -> Option<CString> {
        // Cstring does not need a trailing null, so if we have one, ignore it.
        let l: usize = unsafe { (*self.raw_berval).len };
        let d_slice = unsafe { slice::from_raw_parts((*self.raw_berval).data, l) };
        CString::new(d_slice)
            .or_else(|e| {
                // Try it again, but with one byte less to trim a potential trailing null that
                // could have been allocated, and ensure it has at least 1 byte of good data
                // remaining.
                if l > 1 {
                    let d_slice = unsafe { slice::from_raw_parts((*self.raw_berval).data, l - 1) };
                    CString::new(d_slice)
                } else {
                    Err(e)
                }
            })
            .map_err(|_| {
                log_error!(
                    ErrorLevel::Trace,
                    "invalid ber parse attempt, may contain a null byte? -> {:?}",
                    self
                );
            })
            .ok()
    }

    /// Attempt to decode the berval bytes as a UTF-8 string.
    ///
    /// Calls `to_cstring` first, then converts the `CString` to a `String`.
    /// Returns `None` and logs at `Trace` level on any conversion failure.
    #[must_use]
    pub fn to_utf8_string(&self) -> Option<String> {
        // Convert a Some to a rust string.
        self.to_cstring().and_then(|v| {
            v.into_string()
                .map_err(|_| {
                    log_error!(
                        ErrorLevel::Trace,
                        "failed to convert cstring to string -> {:?}",
                        self
                    );
                })
                .ok()
        })
    }
}
