//! Compiled LDAP filter wrapper ([`SlapiFilter`]).
//!
//! A compiled filter can be tested against multiple entries efficiently
//! without re-parsing the filter string each time.
//!
//! ```rust,ignore
//! let filter = SlapiFilter::compile("(objectClass=ipaHost)")
//!     .ok_or(PluginError::InvalidFilter)?;
//!
//! if filter.test(pb, &entry) {
//!     // entry matches
//! }
//! ```

use crate::entry::EntryRef;
use crate::pblock::PblockRef;
use std::ffi::CString;
use std::os::raw::c_char;

extern "C" {
    /// Parse an LDAP filter string into an internal `Slapi_Filter *`.
    ///
    /// Returns `NULL` if `str` is not a valid LDAP filter.  The caller is
    /// responsible for freeing the result with `slapi_filter_free`.
    fn slapi_str2filter(str: *const c_char) -> *mut libc::c_void;

    /// Free a compiled `Slapi_Filter *`.
    ///
    /// If `recurse` is non-zero, sub-filters of composite filters (AND, OR,
    /// NOT) are freed recursively.  Pass `1` in all normal cases.
    fn slapi_filter_free(f: *mut libc::c_void, recurse: i32);

    /// Test an entry against a compiled filter in the context of operation `pb`.
    ///
    /// `verify_access` controls whether ACL access to the tested attributes is
    /// checked.  Pass `0` for plugin-internal filter tests.
    /// Returns `0` if the entry matches; non-zero otherwise.
    fn slapi_vattr_filter_test(
        pb: *const libc::c_void,
        e: *const libc::c_void,
        f: *const libc::c_void,
        verify_access: i32,
    ) -> i32;
}

/// A borrowed reference to an LDAP filter owned by a pblock or another object.
///
/// Created by [`PblockRef::get_search_filter_ref`]; the filter is owned by DS
/// and must not be freed.  The lifetime `'a` ties this reference to the
/// pblock it came from.
///
/// [`PblockRef::get_search_filter_ref`]: crate::pblock::PblockRef::get_search_filter_ref
pub struct SlapiFilterRef<'a> {
    /// Raw `*mut Slapi_Filter` borrowed from DS.
    raw_f: *mut libc::c_void,
    /// Tie lifetime to the source pblock or object.
    _marker: std::marker::PhantomData<&'a ()>,
}

impl SlapiFilterRef<'_> {
    /// Wrap a raw filter pointer borrowed from DS.
    ///
    /// # Safety
    ///
    /// `raw_f` must be a valid non-null `Slapi_Filter *` that outlives `'a`.
    /// The caller must not free or modify it.
    #[must_use]
    pub(crate) unsafe fn new(raw_f: *mut libc::c_void) -> Self {
        SlapiFilterRef {
            raw_f,
            _marker: std::marker::PhantomData,
        }
    }

    /// Test whether `entry` matches this filter in the context of operation `pb`.
    ///
    /// When `verify_access` is `true`, DS additionally checks ACL read access.
    /// Pass `false` for plugin-internal filter tests.
    ///
    /// Returns `true` if the entry matches.
    pub fn test(&self, pb: &mut PblockRef, entry: &EntryRef, verify_access: bool) -> bool {
        let raw_pb = unsafe { pb.as_ptr() };
        let rc = unsafe {
            slapi_vattr_filter_test(
                raw_pb,
                entry.as_ptr(),
                self.raw_f.cast_const(),
                i32::from(verify_access),
            )
        };
        rc == 0
    }
}

/// A compiled SLAPI LDAP filter.
///
/// Constructed from a filter string via [`SlapiFilter::compile`].
/// The underlying `Slapi_Filter *` is freed recursively via
/// `slapi_filter_free` on drop.
///
/// `SlapiFilter` is `Send` and `Sync` so it can be stored in shared plugin
/// configuration (e.g. behind an `Arc<RwLock<_>>`).  DS filter objects are
/// not inherently thread-safe, but within a single plugin operation they are
/// accessed only from the one SLAPI thread calling the hook.
pub struct SlapiFilter {
    /// Raw `*mut Slapi_Filter` allocated by `slapi_str2filter`.
    raw_f: *mut libc::c_void,
}

// SLAPI filter objects are not inherently thread-safe, but within a single
// plugin operation they are only accessed from the one SLAPI thread calling
// the hook.  Marking Send allows storing them behind a RwLock in config.
unsafe impl Send for SlapiFilter {}
unsafe impl Sync for SlapiFilter {}

impl Drop for SlapiFilter {
    /// Free the compiled filter and all sub-filters recursively.
    fn drop(&mut self) {
        if !self.raw_f.is_null() {
            unsafe { slapi_filter_free(self.raw_f, 1) }
        }
    }
}

impl SlapiFilter {
    /// Compile an LDAP filter string.
    ///
    /// Calls `slapi_str2filter`.  Returns `None` if:
    /// - `s` contains an interior NUL byte, or
    /// - DS cannot parse the filter (invalid LDAP filter syntax).
    #[must_use]
    pub fn compile(s: &str) -> Option<Self> {
        let cs = CString::new(s).ok()?;
        let raw_f = unsafe { slapi_str2filter(cs.as_ptr()) };
        if raw_f.is_null() {
            None
        } else {
            Some(SlapiFilter { raw_f })
        }
    }

    /// Test whether `entry` matches this filter in the context of operation `pb`.
    ///
    /// Calls `slapi_vattr_filter_test` with `verify_access = 0` (no ACL
    /// check).  Returns `true` if the entry matches the filter.
    pub fn test(&self, pb: &mut PblockRef, entry: &EntryRef) -> bool {
        let raw_pb = unsafe { pb.as_ptr() };
        let rc = unsafe {
            slapi_vattr_filter_test(raw_pb, entry.as_ptr(), self.raw_f.cast_const(), 0)
        };
        rc == 0
    }
}
