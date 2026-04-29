//! SLAPI distinguished name types: [`Sdn`] (owned) and [`SdnRef`] (borrowed).
//!
//! # Types
//!
//! | Type | Ownership | Drop behaviour |
//! |------|-----------|----------------|
//! | [`Sdn`] | Owned (created by Rust via `slapi_sdn_new_dn_byval`) | `slapi_sdn_free` on drop |
//! | [`SdnRef`] | Borrowed (DS owns the memory) | No drop action |
//! | [`NdnRef`] | Borrowed (points into an `SdnRef`) | No drop action |
//!
//! `Sdn` derefs to `SdnRef`, so all `SdnRef` methods are available on both.
//! `Sdn` implements `Send` — it is safe to move across threads as long as no
//! other thread holds a reference to the underlying DS SDN.
//!
//! # Creating an `Sdn`
//!
//! ```rust,ignore
//! let sdn = Sdn::try_from("cn=accounts,dc=example,dc=com")
//!     .map_err(|_| PluginError::InvalidConfiguration)?;
//! ```
//!
//! For an already-NUL-terminated `CStr` use `Sdn::from(cstr)`.

use crate::ffi;
use std::convert::TryFrom;
use std::ffi::{CStr, CString};
use std::ops::Deref;
use std::os::raw::c_char;

extern "C" {
    /// Return the DN string stored inside `sdn`.
    ///
    /// The returned pointer is valid for the lifetime of `sdn`; do not free it.
    fn slapi_sdn_get_dn(sdn: *const libc::c_void) -> *const c_char;

    /// Allocate a new `Slapi_DN` by copying the provided DN string.
    ///
    /// DS allocates and owns the new SDN; it must be freed with
    /// [`slapi_sdn_free`].  Returns `NULL` on allocation failure.
    fn slapi_sdn_new_dn_byval(dn: *const c_char) -> *mut libc::c_void;

    /// Return non-zero if `sdn` falls under `suffix_sdn`.
    ///
    /// Equivalent to checking whether `suffix_sdn` is a suffix of `sdn`.
    fn slapi_sdn_issuffix(sdn: *const libc::c_void, suffix_sdn: *const libc::c_void) -> i32;

    /// Free a `Slapi_DN *` previously allocated by SLAPI.
    ///
    /// Accepts a pointer-to-pointer so it can set the caller's pointer to NULL.
    fn slapi_sdn_free(sdn: *mut *mut libc::c_void);

    /// Deep-copy a `Slapi_DN`.
    ///
    /// The returned `Slapi_DN *` is owned by the caller and must be freed with
    /// [`slapi_sdn_free`].
    fn slapi_sdn_dup(sdn: *const libc::c_void) -> *mut libc::c_void;

    /// Return non-zero if `dn` equals the Directory Manager DN.
    ///
    /// The Directory Manager DN is read from `nsslapd-rootdn` in `cn=config`.
    fn slapi_dn_isroot(dn: *const c_char) -> i32;

    /// Return non-zero if `parent` is the **direct** parent of `child`.
    fn slapi_sdn_isparent(parent: *const libc::c_void, child: *const libc::c_void) -> i32;
}

/// A borrowed reference to a SLAPI distinguished name (`Slapi_DN`).
///
/// `SdnRef` does not own the underlying `Slapi_DN`; DS (or the enclosing
/// [`Sdn`]) is responsible for its lifetime.  Obtained from:
///
/// - `Sdn::deref()` — borrows the owned SDN.
/// - `PblockRef::get_target_sdn()` — DS-owned pointer valid for the hook
///   invocation.
/// - `SdnRef::backend_suffix()` — DS-owned pointer valid for server lifetime.
#[derive(Debug)]
pub struct SdnRef {
    /// Raw `*const Slapi_DN` owned by DS or by the enclosing [`Sdn`].
    raw_sdn: *const libc::c_void,
}

/// A borrowed reference to a normalised DN string.
///
/// Returned by [`SdnRef::as_ndnref`].  The underlying pointer is owned by
/// the `SdnRef` (and ultimately DS); `NdnRef` must not outlive the `SdnRef`
/// from which it was created.
#[derive(Debug)]
pub struct NdnRef {
    /// Raw `*const c_char` pointing into a `Slapi_DN`'s normalised DN buffer.
    raw_ndn: *const c_char,
}

/// An owned SLAPI distinguished name.
///
/// Created via [`TryFrom<&str>`] or [`From<&CStr>`].  The underlying
/// `Slapi_DN` is allocated with `slapi_sdn_new_dn_byval` and freed with
/// `slapi_sdn_free` on drop.
///
/// `Sdn` derefs to [`SdnRef`] so all `SdnRef` methods are available on it.
/// `Sdn` is `Send` — it is safe to move between threads.
#[derive(Debug)]
pub struct Sdn {
    /// Inner borrowed reference sharing all `SdnRef` methods via `Deref`.
    value: SdnRef,
}

/// # Safety
///
/// `Sdn` wraps a heap-allocated `Slapi_DN` that is not shared.  Moving the
/// `Sdn` to another thread is safe as long as no thread holds a raw pointer
/// into the same `Slapi_DN`.
unsafe impl Send for Sdn {}

impl From<&CStr> for Sdn {
    /// Create an `Sdn` by copying the DN from a NUL-terminated `CStr`.
    ///
    /// Calls `slapi_sdn_new_dn_byval`, which allocates a new `Slapi_DN`
    /// containing its own copy of the DN string.
    fn from(value: &CStr) -> Self {
        Sdn {
            value: SdnRef {
                raw_sdn: unsafe { slapi_sdn_new_dn_byval(value.as_ptr()) },
            },
        }
    }
}

impl TryFrom<&str> for Sdn {
    type Error = ();

    /// Create an `Sdn` from a Rust `&str`.
    ///
    /// Fails with `Err(())` if `value` contains an interior NUL byte.
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let cstr = CString::new(value).map_err(|_| ())?;
        Ok(Self::from(cstr.as_c_str()))
    }
}

impl Clone for Sdn {
    /// Deep-copy this `Sdn` via `slapi_sdn_dup`.
    fn clone(&self) -> Self {
        let raw_sdn = unsafe { slapi_sdn_dup(self.value.raw_sdn) };
        Sdn {
            value: SdnRef { raw_sdn },
        }
    }
}

impl Drop for Sdn {
    fn drop(&mut self) {
        unsafe {
            let mut p = self.value.raw_sdn.cast_mut();
            slapi_sdn_free(&mut p);
        }
    }
}

impl Deref for Sdn {
    type Target = SdnRef;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl SdnRef {
    /// Wrap a raw DS SDN pointer in an `SdnRef`.
    ///
    /// The caller must ensure the pointer remains valid for the lifetime of the
    /// returned `SdnRef`.  DS-owned pointers (e.g. from pblock getters) are
    /// valid for the duration of the hook invocation.
    #[must_use]
    pub fn new(raw_sdn: *const libc::c_void) -> Self {
        SdnRef { raw_sdn }
    }

    /// Return a [`NdnRef`] pointing at the normalised DN string inside this SDN.
    ///
    /// # Safety
    /// The returned `NdnRef` borrows the internal pointer of this `SdnRef`.
    /// The caller must ensure the `SdnRef` outlives the returned `NdnRef`,
    /// otherwise this will be a use-after-free.
    #[must_use]
    pub unsafe fn as_ndnref(&self) -> NdnRef {
        let raw_ndn = slapi_sdn_get_dn(self.raw_sdn);
        NdnRef { raw_ndn }
    }

    /// Return the DN as a `String`.
    ///
    /// Calls `slapi_sdn_get_dn` to obtain the DN character pointer, then
    /// converts it to an owned `String` (replacing invalid UTF-8 with the
    /// replacement character via `to_string_lossy`).  Returns an empty string
    /// when the SDN has no DN set (`slapi_sdn_get_dn` returned NULL).
    #[must_use]
    pub fn to_dn_string(&self) -> String {
        let dn_raw = unsafe { slapi_sdn_get_dn(self.raw_sdn) };
        if dn_raw.is_null() {
            return String::new();
        }
        let dn_cstr = unsafe { CStr::from_ptr(dn_raw) };
        dn_cstr.to_string_lossy().to_string()
    }

    /// Return the normalized DN (NDN) as a `String`.
    ///
    /// Calls `slapi_sdn_get_ndn`, which returns the canonicalised lowercase form
    /// used for matching.  Use this wherever the C plugin called `get_ndn`, e.g.
    /// when building container DNs stored in the map cache.
    #[must_use]
    pub fn to_ndn_string(&self) -> String {
        let ndn_raw = unsafe { ffi::slapi_sdn_get_ndn(self.raw_sdn) };
        if ndn_raw.is_null() {
            return String::new();
        }
        let ndn_cstr = unsafe { CStr::from_ptr(ndn_raw) };
        ndn_cstr.to_string_lossy().to_string()
    }

    /// Return the raw `*const Slapi_DN` pointer.
    ///
    /// Valid for the lifetime of this `SdnRef` (or its parent [`Sdn`]).
    #[must_use]
    pub fn as_ptr(&self) -> *const libc::c_void {
        self.raw_sdn
    }

    /// Return `true` if this DN falls under `other` (i.e. `other` is a suffix).
    ///
    /// Calls `slapi_sdn_issuffix(self, other)`.  For example,
    /// `"cn=users,dc=example,dc=com"` is below `"dc=example,dc=com"`.
    #[must_use]
    pub fn is_below_suffix(&self, other: &SdnRef) -> bool {
        let rc = unsafe { slapi_sdn_issuffix(self.raw_sdn, other.raw_sdn) };
        rc != 0
    }

    /// Return `true` if `self` is the **direct** parent of `child`.
    ///
    /// Calls `slapi_sdn_isparent`.  For example, `"dc=example,dc=com"` is the
    /// direct parent of `"cn=users,dc=example,dc=com"`.
    #[must_use]
    pub fn is_parent_of(&self, child: &SdnRef) -> bool {
        unsafe { slapi_sdn_isparent(self.raw_sdn, child.raw_sdn) != 0 }
    }

    /// Return the backend suffix SDN that serves this DN, or `None`.
    ///
    /// Calls `slapi_get_suffix_by_dn` (from [`crate::ffi`]).  The returned
    /// `SdnRef` points to DS-owned memory valid for the lifetime of the server
    /// process; it must not be freed.
    #[must_use]
    pub fn backend_suffix(&self) -> Option<SdnRef> {
        let ptr = unsafe { ffi::slapi_get_suffix_by_dn(self.raw_sdn) };
        if ptr.is_null() {
            None
        } else {
            Some(SdnRef::new(ptr))
        }
    }
}

impl NdnRef {
    /// Return the raw normalised DN pointer.
    ///
    /// Valid for the lifetime of the [`SdnRef`] from which this `NdnRef` was
    /// created.
    pub(crate) fn as_ptr(&self) -> *const c_char {
        self.raw_ndn
    }
}

/// Return `true` if `dn` is the Directory Manager (root) DN.
///
/// Calls `slapi_dn_isroot` after converting `dn` to a `CString`.  Returns
/// `false` if `dn` contains an interior NUL byte.
#[must_use]
pub fn dn_is_root(dn: &str) -> bool {
    let Ok(cdn) = CString::new(dn) else {
        return false;
    };
    unsafe { slapi_dn_isroot(cdn.as_ptr()) != 0 }
}
