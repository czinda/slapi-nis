//! Internal LDAP search support for 389-ds SLAPI plugins.
//!
//! This module wraps the 389-ds internal-search API
//! (`slapi_search_internal_get_entry`,
//! `slapi_search_internal_set_pb_ext`,
//! `slapi_search_internal_callback_pb`) and exposes it through safe,
//! closure-based Rust types.
//!
//! ## Public surface
//!
//! | Item | Kind | Purpose |
//! |------|------|---------|
//! | [`Search`] | struct | Entry point for all plugin-initiated searches. |
//! | [`SearchScope`] | enum | Base / Onelevel / Subtree scope selector. |
//! | [`SearchResult`] | struct | RAII pblock guard returned by the deprecated `execute()` path. |
//! | [`search_get_entry`] | fn | *(deprecated)* Free-function alias for [`Search::get_entry`]. |
//!
//! ## Lifecycle of a closure-based search
//!
//! 1. The caller invokes one of [`Search::for_each`], [`Search::collect`],
//!    or [`Search::find_first`] with a base DN, scope, filter, plugin ID,
//!    and a closure.
//! 2. The method allocates a [`Pblock`], converts the filter to a `CString`,
//!    and calls `slapi_search_internal_set_pb_ext` to configure the search.
//! 3. The closure is boxed as `Box<dyn FnMut(&EntryRef) -> i32>` and its
//!    address is passed as the `cb_data` pointer to
//!    `slapi_search_internal_callback_pb`, alongside the concrete
//!    `closure_trampoline` function pointer.
//! 4. DS executes the search synchronously and calls
//!    `closure_trampoline(entry_ptr, cb_data)` once per matching entry on
//!    the same thread.  The trampoline casts `cb_data` back to the boxed
//!    closure and invokes it with a borrowed [`EntryRef`].
//! 5. After all entries are processed, the method reads the operation result
//!    from the pblock and returns `Ok(…)` or `Err(LDAPError)`.
//!
//! Because DS calls back synchronously, closures need neither `Send` nor
//! `'static`, and can capture `&mut` bindings from the enclosing scope
//! directly (in `for_each`) or via `RefCell` (in `collect` / `find_first`).
//!
//! ## Deprecated builder path
//!
//! [`Search::new_map_entry`] + [`Search::execute`] is an older API that
//! requires a raw `extern "C"` callback, a manually managed `cbdata` struct,
//! and `unsafe impl Send`.  It is retained for backwards compatibility but
//! should not be used in new code.

// Crate-internal types used by the search API.
use crate::dn::SdnRef; // borrowed SLAPI DN reference
use crate::entry::{EntryRef, OwnedEntry}; // borrowed / owned entry wrappers
use crate::error::{LDAPError, PluginError}; // error enums returned by search methods
use crate::pblock::Pblock; // owned pblock (allocated / freed by Rust)
use crate::plugin::PluginIdRef; // plugin identity token for internal ops

// Standard-library types.
use std::ffi::CString; // NUL-terminated filter string kept alive alongside the pblock
use std::ops::Deref; // Deref<Target = PblockRef> used to reach pblock raw pointer
use std::os::raw::c_char; // *const c_char for FFI parameter types

extern "C" {
    /// Fetch a single directory entry by DN.
    ///
    /// `slapi_search_internal_get_entry(dn, attrlist, ret_entry, caller_id)`
    ///
    /// - `dn` — `*const Slapi_DN`; the DN to look up.
    /// - `attrlist` — `NULL`-terminated array of attribute names to return, or
    ///   `NULL` to request all attributes.
    /// - `ret_entry` — out-parameter; set to the found `*mut Slapi_Entry` on
    ///   success.  The caller is responsible for freeing it with
    ///   `slapi_entry_free`.
    /// - `caller_id` — plugin identity token (from `SLAPI_PLUGIN_IDENTITY`);
    ///   used for access-control checks.
    ///
    /// Returns 0 (`LDAP_SUCCESS`) on success or an LDAP result code on failure.
    /// A return code of 0 with `*ret_entry == NULL` means the DN was not found.
    fn slapi_search_internal_get_entry(
        dn: *const libc::c_void,
        attrlist: *const *const c_char,
        ret_entry: *mut *mut libc::c_void,
        caller_id: *const libc::c_void,
    ) -> i32;
}

/// Fetch a single entry by DN using `slapi_search_internal_get_entry`.
///
/// Calls `slapi_search_internal_get_entry(dn, attrlist=NULL, &ret_entry,
/// plugin_id)`, which performs a base-scoped internal search for `dn` and
/// returns the entry if found.  Passing `NULL` for the attribute list
/// requests all attributes.
///
/// On success the returned [`OwnedEntry`] owns the entry pointer and will
/// free it via `slapi_entry_free` when dropped.
///
/// # Errors
///
/// - `Ok(entry)` — entry found and returned.
/// - `Err(LDAPError::Unknown)` with underlying code 32 — `dn` does not exist
///   in the local DIT (`LDAP_NO_SUCH_OBJECT`).
/// - `Err(LDAPError::Unknown)` with underlying code 10 — `dn` is a referral
///   (`LDAP_REFERRAL`); treat as a no-op rather than an error.
/// - `Err(LDAPError::*)` — other LDAP error from the internal search.
///
/// # Deprecated
///
/// Use [`Search::get_entry`] instead so that all search operations are
/// accessed through a single type.
#[deprecated(since = "0.1.0", note = "use Search::get_entry instead")]
pub fn search_get_entry(dn: &SdnRef, plugin_id: PluginIdRef) -> Result<OwnedEntry, LDAPError> {
    let mut raw_e: *mut libc::c_void = std::ptr::null_mut();
    let rc = unsafe {
        slapi_search_internal_get_entry(
            dn.as_ptr(),
            std::ptr::null(),
            &mut raw_e,
            plugin_id.raw_pid,
        )
    };
    if rc == 0 && !raw_e.is_null() {
        Ok(unsafe { OwnedEntry::from_raw(raw_e) })
    } else if rc == 0 {
        Err(LDAPError::from(32)) // LDAP_NO_SUCH_OBJECT
    } else {
        Err(LDAPError::from(rc))
    }
}

extern "C" {
    /// Configure a pblock for an internal search operation.
    ///
    /// `slapi_search_internal_set_pb_ext(pb, base, scope, filter, attrs,
    ///  attrsonly, controls, uniqueid, plugin_ident, op_flags)`
    ///
    /// Must be called before [`slapi_search_internal_callback_pb`].  DS stores
    /// a raw pointer to `filter` without copying it, so the `CString` backing
    /// `filter` must remain valid until after the search executes.
    ///
    /// - `pb` — `*mut Slapi_PBlock`; the pblock to configure.
    /// - `base` — `*const Slapi_DN`; search base DN.
    /// - `scope` — `LDAP_SCOPE_BASE` (0), `LDAP_SCOPE_ONELEVEL` (1), or
    ///   `LDAP_SCOPE_SUBTREE` (2).
    /// - `filter` — NUL-terminated LDAP filter string; pointer is stored as-is.
    /// - `attrs` — `NULL`-terminated attribute name array, or `NULL` for all.
    /// - `attrsonly` — non-zero to return attribute types only (no values).
    /// - `controls` — `NULL`-terminated `LDAPControl **`, or `NULL`.
    /// - `uniqueid` — entry unique-ID constraint, or `NULL`.
    /// - `plugin_ident` — plugin identity token for access-control checks.
    /// - `op_flags` — internal operation flags (pass 0 for default behaviour).
    fn slapi_search_internal_set_pb_ext(
        pb: *const libc::c_void,
        base: *const libc::c_void,
        scope: i32,
        filter: *const c_char,
        attrs: *const *const c_char,
        attrsonly: i32,
        controls: *const *const libc::c_void,
        uniqueid: *const c_char,
        plugin_ident: *const libc::c_void,
        op_flags: i32,
    );
    /// Execute an internal search and invoke callbacks for each result.
    ///
    /// `slapi_search_internal_callback_pb(pb, cb_data, cb_result_ptr,
    ///  cb_entry_ptr, cb_referral_ptr)`
    ///
    /// Must be called after [`slapi_search_internal_set_pb_ext`].  DS calls the
    /// callbacks synchronously on the same thread before returning.
    ///
    /// - `pb` — `*mut Slapi_PBlock`; the configured pblock.
    /// - `cb_data` — opaque pointer forwarded as the second argument to each
    ///   callback; used to pass caller state without a global variable.
    /// - `cb_result_ptr` — `plugin_result_callback` called once with the final
    ///   LDAP result code; pass `NULL` to ignore.
    /// - `cb_entry_ptr` — `plugin_search_entry_callback` called once per
    ///   matching entry as `fn(entry, cb_data) -> i32`; pass `NULL` to ignore.
    /// - `cb_referral_ptr` — `plugin_referral_entry_callback` called for each
    ///   referral; pass `NULL` to ignore.
    ///
    /// Returns 0 on success or an LDAP result code on failure.  The operation
    /// result code is also written into the pblock and can be read back with
    /// `slapi_pblock_get(pb, SLAPI_PLUGIN_INTOP_RESULT, &rc)`.
    fn slapi_search_internal_callback_pb(
        pb: *const libc::c_void,
        cb_data: *const libc::c_void,
        cb_result_ptr: *const libc::c_void,
        cb_entry_ptr: *const libc::c_void,
        cb_referral_ptr: *const libc::c_void,
    ) -> i32;
}

/// Scope of an internal LDAP search, passed to `slapi_search_internal_set_pb_ext`.
///
/// Corresponds to the three standard LDAP search scopes defined in RFC 4511
/// and the `LDAP_SCOPE_*` constants in `ldap.h`.
#[derive(Debug)]
#[repr(i32)]
pub enum SearchScope {
    /// Search the base DN only (`LDAP_SCOPE_BASE`, value 0).
    ///
    /// Returns at most one entry: the entry whose DN exactly matches `basedn`.
    Base = 0,
    /// Search the immediate children of the base DN (`LDAP_SCOPE_ONELEVEL`, value 1).
    ///
    /// Returns entries whose parent DN is exactly `basedn`; the base entry
    /// itself is not included.
    Onelevel = 1,
    /// Search the base DN and all its descendants (`LDAP_SCOPE_SUBTREE`, value 2).
    ///
    /// Returns the base entry and every entry anywhere below it in the DIT.
    /// This is the most commonly used scope for plugin searches.
    Subtree = 2,
}

/// Selects the callback strategy used when [`Search::execute`] runs the search.
///
/// This is an internal implementation detail of the deprecated
/// [`Search::new_map_entry`] + [`Search::execute`] builder path.  The
/// closure-based APIs ([`Search::for_each`], [`Search::collect`],
/// [`Search::find_first`]) never construct a `SearchType` value.
enum SearchType {
    /// Raw `extern "C"` entry callback with a type-erased data pointer.
    ///
    /// Passed directly to `slapi_search_internal_callback_pb` as the
    /// `cb_entry_ptr` and `cb_data` arguments.  DS calls
    /// `fn(entry_ptr, cbdata_ptr)` once per matching entry.
    ///
    /// Field 0: the `extern "C"` entry callback function pointer.
    /// Field 1: opaque `*const c_void` pointing to the caller's `cbdata`; cast
    /// back to the original type inside the callback.
    InternalMapEntry(
        extern "C" fn(*const core::ffi::c_void, *const core::ffi::c_void) -> i32,
        *const libc::c_void,
    ),
    // InternalMapResult
    // InternalMapReferral
}

/// The entry point for all plugin-initiated internal LDAP searches.
///
/// `Search` wraps the two-step SLAPI internal-search API
/// (`slapi_search_internal_set_pb_ext` followed by
/// `slapi_search_internal_callback_pb`) and exposes it through safe,
/// closure-based associated functions.  All searches run against the local
/// 389-ds instance using the plugin's identity token for access-control.
///
/// ## Choosing the right method
///
/// | Method | Closure | Returns | Use when |
/// |--------|---------|---------|----------|
/// | [`Search::for_each`] | `FnMut(&EntryRef)` | `Result<(), LDAPError>` | Side-effects per entry; can capture `&mut` directly. |
/// | [`Search::collect`] | `Fn(&EntryRef) -> Option<T>` | `Result<Vec<T>, LDAPError>` | Map entries to values and collect into a `Vec`. |
/// | [`Search::find_first`] | `Fn(&EntryRef) -> Option<T>` | `Result<Option<T>, LDAPError>` | Return the first mapped value. |
/// | [`Search::get_entry`] | — | `Result<OwnedEntry, LDAPError>` | Fetch a single entry by DN. |
///
/// All four methods run the search to completion in a single call — there is
/// no separate build/execute step.  DS invokes the entry callback
/// synchronously on the same thread, so closures require neither `Send` nor
/// `'static`.
///
/// ## `for_each` vs `collect`
///
/// `for_each` accepts `FnMut`, so the closure can capture `&mut` bindings
/// directly.  `collect` accepts only `Fn` (because the mapping closure is
/// called from within a `FnMut` in `for_each`); use a `RefCell` if the
/// closure needs mutable state beyond the mapped return value.
///
/// ## Error handling
///
/// All methods return `Err(LDAPError)` only when the internal search
/// *operation* fails (e.g. the base DN does not exist or access is denied).
/// Zero results is **not** an error — `for_each` returns `Ok(())`,
/// `collect` returns `Ok(vec![])`, and `find_first` returns `Ok(None)`.
///
/// ## Examples
///
/// ```rust,ignore
/// // Accumulate with for_each (FnMut — direct &mut capture).
/// let mut fqdns: Vec<String> = Vec::new();
/// Search::for_each(
///     &base_sdn, SearchScope::Subtree, "(objectClass=ipaHost)",
///     plugin_id(),
///     |e| { if let Some(f) = e.get_attr_charptr("fqdn") { fqdns.push(f); } },
/// )?;
///
/// // Map with collect (Fn — no mutation needed).
/// let fqdns: Vec<String> = Search::collect(
///     &base_sdn, SearchScope::Subtree, "(objectClass=ipaHost)",
///     plugin_id(),
///     |e| e.get_attr_charptr("fqdn"),
/// )?;
///
/// // Find a single entry by filter.
/// let host: Option<OwnedEntry> = Search::find_first(
///     &base_sdn, SearchScope::Subtree, "(fqdn=web.example.com)",
///     plugin_id(),
///     |e| Some(e.dup()),
/// )?;
///
/// // Fetch a single entry by DN.
/// let entry: OwnedEntry = Search::get_entry(&target_sdn, plugin_id())?;
/// ```
///
/// ## Deprecated builder path
///
/// [`Search::new_map_entry`] + [`Search::execute`] is the older API.  It
/// requires a raw `extern "C"` callback, a manually managed `cbdata` struct,
/// and `unsafe impl Send` on the accumulator type.  New code should use the
/// closure-based methods above.
///
/// # Internal representation
///
/// `Search` holds an owned [`Pblock`] (freed on drop via
/// `slapi_pblock_destroy`), the filter as a `CString` kept alive for the
/// duration of the search (DS stores a raw pointer to it without copying),
/// and a `SearchType` discriminant that selects the callback strategy used
/// by the deprecated `execute()` path.
pub struct Search {
    /// The internal pblock used to configure and execute the search.
    /// Freed via `slapi_pblock_destroy` when `Search` is dropped.
    pb: Pblock,
    /// The LDAP filter string as a NUL-terminated `CString`.
    ///
    /// Kept alive here for the entire lifetime of `Search` because
    /// `slapi_search_internal_set_pb_ext` stores a raw pointer to the filter
    /// string without copying it.  Dropping this field before the search
    /// executes would leave DS with a dangling pointer.
    ///
    /// `None` only for the closure-based paths (`for_each` / `collect` /
    /// `find_first`), which manage their own local `CString` and do not
    /// produce a `Search` value.
    filter: Option<CString>,
    /// Discriminant that selects the callback strategy used by [`Search::execute`].
    ///
    /// Currently only `InternalMapEntry` (raw `extern "C"` function pointer +
    /// opaque `cbdata` pointer) is implemented.  The closure-based APIs bypass
    /// this field entirely and never construct a `Search` value.
    stype: SearchType,
}

/// RAII guard returned by the deprecated [`Search::execute`] path.
///
/// `SearchResult` exists purely to ensure the internal pblock is freed via
/// `slapi_pblock_destroy` when the search is done, regardless of whether the
/// caller inspects the return value or discards it with `let _ = …`.  Without
/// this wrapper the pblock would need to be freed manually, which is easy to
/// forget and would leak DS-side resources.
///
/// The struct carries **no query results** — results are delivered
/// synchronously to the `extern "C"` callback registered with
/// [`Search::new_map_entry`] as DS iterates over matching entries.  By the
/// time `execute` returns (and `SearchResult` is constructed), all callbacks
/// have already been invoked and any accumulated data lives in the caller's
/// `cbdata` struct.
///
/// `SearchResult` exposes no public methods.  It is intentionally opaque:
/// the only meaningful action is to drop it (freeing the pblock) or to
/// hold it alive if the pblock must outlive the current scope for some reason.
///
/// Returned only by the deprecated [`Search::execute`] path.  The
/// closure-based APIs ([`Search::for_each`], [`Search::collect`],
/// [`Search::find_first`]) manage pblock lifetime internally and do not
/// return a `SearchResult`.
///
/// # Example
///
/// ```rust,ignore
/// // The SearchResult is dropped at the end of the statement,
/// // which frees the pblock.
/// Search::new_map_entry(&base, scope, filter, plugin_id(), &cbdata, my_cb)?
///     .execute()?;
/// ```
pub struct SearchResult {
    /// The pblock that was used to execute the search.
    ///
    /// Held here solely for RAII cleanup: `Pblock` calls
    /// `slapi_pblock_destroy` on drop, releasing all DS-side resources
    /// associated with the completed search operation.  The leading
    /// underscore suppresses the unused-field lint; no Rust code reads
    /// this field after construction.
    _pb: Pblock,
}

/// `extern "C"` entry callback that forwards each DS result entry to a
/// type-erased Rust closure.
///
/// This is the single concrete function pointer passed to
/// `slapi_search_internal_callback_pb` by [`Search::for_each`].  Because
/// `slapi_search_internal_callback_pb` requires a plain function pointer (not a
/// generic or a fat pointer), all Rust closures must be routed through a single
/// concrete trampoline.  Type information is recovered at call time by casting
/// `raw_data` back to the original closure type.
///
/// # Calling convention
///
/// DS calls `closure_trampoline(entry_ptr, cbdata_ptr)` once per matching
/// entry, where:
///
/// - `entry_ptr` — raw `*const Slapi_Entry`; wrapped in an [`EntryRef`] for
///   the duration of the call (DS owns the memory and frees it after the
///   callback returns).
/// - `cbdata_ptr` — `&mut Box<dyn FnMut(&EntryRef) -> i32>` cast to
///   `*const c_void`; points into the stack frame of the [`Search::for_each`]
///   call that initiated the search.
///
/// # Safety
///
/// The pointer in `raw_data` is valid because DS calls back synchronously
/// (on the same thread, inside `slapi_search_internal_callback_pb`), so the
/// stack frame that holds the `Box<dyn FnMut(…)>` is guaranteed to be live for
/// the duration of every callback invocation.  No `Send` or `'static` bound is
/// therefore needed on the closure.
extern "C" fn closure_trampoline(raw_e: *const libc::c_void, raw_data: *const libc::c_void) -> i32 {
    // SAFETY: raw_data is &mut Box<dyn FnMut(...)> cast to *const c_void.
    // DS calls back synchronously so the stack frame (and thus the pointer) is valid.
    let cb = unsafe { &mut *(raw_data as *mut Box<dyn FnMut(&EntryRef) -> i32>) };
    let entry = EntryRef::new(raw_e);
    cb(&entry)
}

impl Search {
    /// Fetch a single entry by DN using `slapi_search_internal_get_entry`.
    ///
    /// Performs a base-scoped internal search for `dn`, requesting all
    /// attributes (`attrlist = NULL`).  The `plugin_id` token is required so
    /// DS can apply access-control checks for the calling plugin.
    ///
    /// On success the returned [`OwnedEntry`] owns the entry pointer and frees
    /// it via `slapi_entry_free` when dropped.
    ///
    /// Delegates to the deprecated free function [`search_get_entry`]; exposed
    /// here so all search operations are available through the [`Search`] type.
    ///
    /// # Errors
    ///
    /// - `Ok(entry)` — entry found and returned.
    /// - `Err(LDAPError::Unknown)` with underlying code 32 — `dn` does not
    ///   exist in the local DIT (`LDAP_NO_SUCH_OBJECT`).
    /// - `Err(LDAPError::Unknown)` with underlying code 10 — `dn` is a
    ///   referral (`LDAP_REFERRAL`); treat as a no-op rather than an error.
    /// - `Err(LDAPError::*)` — other LDAP error from the internal search.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let entry = Search::get_entry(&target_sdn, plugin_id())?;
    /// ```
    #[allow(deprecated)]
    pub fn get_entry(dn: &SdnRef, plugin_id: PluginIdRef) -> Result<OwnedEntry, LDAPError> {
        search_get_entry(dn, plugin_id)
    }

    /// Build an internal LDAP search that calls a raw `extern "C"` entry callback.
    ///
    /// Configures `slapi_search_internal_set_pb_ext` with the given `basedn`,
    /// `scope`, `filter`, and `plugin_id`, then stores `mapfn` and a raw
    /// pointer to `cbdata` for later execution.  The search is not run until
    /// [`Search::execute`] is called.
    ///
    /// When the search executes, DS calls `mapfn(entry_ptr, cbdata_ptr)` once
    /// per matching entry, where `entry_ptr` is the raw `Slapi_Entry *` and
    /// `cbdata_ptr` is the pointer to `cbdata` cast to `*const c_void`.
    /// The callback must cast `cbdata_ptr` back to `*const T` to access the
    /// shared state.  It should return `0` to continue iteration.
    ///
    /// `T: Send` is required because the raw pointer to `cbdata` is stored
    /// inside the `Search` struct, which may cross thread boundaries before
    /// `execute` is called.
    ///
    /// # Parameters
    ///
    /// - `basedn` — search base DN.
    /// - `scope` — [`SearchScope::Base`], [`SearchScope::Onelevel`], or
    ///   [`SearchScope::Subtree`].
    /// - `filter` — LDAP filter string (e.g. `"(objectClass=ipaHost)"`).
    /// - `plugin_id` — plugin identity token from `plugin_id()`; required for
    ///   internal operations to pass DS access-control checks.
    /// - `cbdata` — reference to caller-managed state shared with `mapfn`.
    /// - `mapfn` — `extern "C"` callback invoked once per result entry.
    ///   Signature: `fn(entry: *const c_void, cbdata: *const c_void) -> i32`.
    ///
    /// Returns `Ok(Search)` ready to be passed to [`Search::execute`], or
    /// `Err(PluginError::InvalidFilter)` if `filter` contains an interior NUL.
    ///
    /// # Deprecated
    ///
    /// Prefer the closure-based APIs instead:
    ///
    /// | Old pattern | Replacement |
    /// |-------------|-------------|
    /// | accumulate into a struct via `extern "C" fn` | [`Search::for_each`] with `FnMut` |
    /// | map entries to a `Vec` | [`Search::collect`] |
    /// | find the first match | [`Search::find_first`] |
    ///
    /// Those methods handle type-erasure and callback wiring internally,
    /// eliminating the need for raw `extern "C"` functions, manual
    /// `cbdata` structs, and `unsafe impl Send`.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError)` if filter setup or search initialization fails.
    #[deprecated(
        since = "0.1.0",
        note = "use Search::for_each, Search::collect, or Search::find_first instead"
    )]
    pub fn new_map_entry<T>(
        basedn: &SdnRef,
        scope: SearchScope,
        filter: &str,
        plugin_id: PluginIdRef,
        cbdata: &T,
        mapfn: extern "C" fn(*const libc::c_void, *const libc::c_void) -> i32,
    ) -> Result<Self, PluginError>
    where
        T: Send,
    {
        // Configure a search based on the requested type.
        let pb = Pblock::new();
        let raw_filter = CString::new(filter).map_err(|_| PluginError::InvalidFilter)?;

        unsafe {
            slapi_search_internal_set_pb_ext(
                pb.deref().as_ptr(),
                basedn.as_ptr(),
                scope as i32,
                raw_filter.as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                std::ptr::null(),
                plugin_id.raw_pid,
                0,
            );
        }

        Ok(Search {
            pb,
            filter: Some(raw_filter),
            stype: SearchType::InternalMapEntry(mapfn, (cbdata as *const T).cast::<libc::c_void>()),
        })
    }

    /// Run a search and call `f` once per matching entry.
    ///
    /// `f` is an `FnMut` closure that receives a borrowed `&EntryRef` for each
    /// result.  Because DS invokes the callback synchronously (on the same
    /// thread, inside `slapi_search_internal_callback_pb`), no `Send` or
    /// `'static` bound is placed on the closure, and `f` may capture `&mut`
    /// references from the enclosing scope directly.
    ///
    /// # Errors
    ///
    /// Returns `Err(LDAPError)` when the internal search operation itself fails
    /// (e.g. the base DN does not exist or access is denied).
    ///
    /// Use `for_each` when you need mutable side-effects per entry without
    /// needing a return value.  For mapping entries to a collected `Vec`, see
    /// [`Search::collect`].  For fetching only the first match, see
    /// [`Search::find_first`].
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let mut fqdns: Vec<String> = Vec::new();
    /// Search::for_each(
    ///     &base_sdn, SearchScope::Subtree, "(objectClass=ipaHost)",
    ///     plugin_id(),
    ///     |e| {
    ///         if let Some(f) = e.get_attr_charptr("fqdn") {
    ///             fqdns.push(f);
    ///         }
    ///     },
    /// )?;
    /// ```
    pub fn for_each<F>(
        base: &SdnRef,
        scope: SearchScope,
        filter: &str,
        plugin_id: PluginIdRef,
        mut f: F,
    ) -> Result<(), LDAPError>
    where
        F: FnMut(&EntryRef),
    {
        // Type-erase the closure so we can pass a thin *const c_void to DS.
        let mut cb: Box<dyn FnMut(&EntryRef) -> i32> = Box::new(|e| {
            f(e);
            0
        });
        let raw_data = std::ptr::addr_of_mut!(cb).cast::<libc::c_void>();

        let mut pb = Pblock::new();
        let raw_filter = CString::new(filter).map_err(|_| LDAPError::Other)?;

        unsafe {
            slapi_search_internal_set_pb_ext(
                pb.deref().as_ptr(),
                base.as_ptr(),
                scope as i32,
                raw_filter.as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                std::ptr::null(),
                plugin_id.raw_pid,
                0,
            );
            slapi_search_internal_callback_pb(
                pb.deref().as_ptr(),
                raw_data,
                std::ptr::null(),
                closure_trampoline as *const libc::c_void,
                std::ptr::null(),
            );
        }

        let result = pb.get_op_result();
        match result {
            0 => Ok(()),
            _ => Err(LDAPError::from(result)),
        }
    }

    /// Run a search and collect results mapped by `f`.
    ///
    /// `f` is a `Fn` closure called for each matching entry.  When `f` returns
    /// `Some(value)`, the value is appended to the result `Vec`; `None` entries
    /// are skipped.  The accumulated `Vec` is returned on success.
    ///
    /// `collect` delegates to [`Search::for_each`] internally.  Because the
    /// mapping closure is called from within a `FnMut` closure, `f` must be
    /// `Fn` (not `FnMut`).  If your closure requires mutable state beyond
    /// what `f`'s return value can express, use [`Search::for_each`] directly
    /// or wrap the state in a `RefCell`:
    ///
    /// ```rust,ignore
    /// let extra = std::cell::RefCell::new(Vec::new());
    /// Search::collect::<(), _>(&base, scope, filter, plugin_id(), |e| {
    ///     extra.borrow_mut().push(e.dup());
    ///     None
    /// })?;
    /// let entries = extra.into_inner();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `Err(LDAPError)` if the search operation itself fails.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// // Collect the first value of "fqdn" from every matching entry.
    /// let fqdns: Vec<String> = Search::collect(
    ///     &base_sdn, SearchScope::Subtree, "(objectClass=ipaHost)",
    ///     plugin_id(),
    ///     |e| e.get_attr_charptr("fqdn"),
    /// )?;
    /// ```
    pub fn collect<T, F>(
        base: &SdnRef,
        scope: SearchScope,
        filter: &str,
        plugin_id: PluginIdRef,
        f: F,
    ) -> Result<Vec<T>, LDAPError>
    where
        F: Fn(&EntryRef) -> Option<T>,
    {
        let mut results: Vec<T> = Vec::new();
        Self::for_each(base, scope, filter, plugin_id, |e| {
            if let Some(v) = f(e) {
                results.push(v);
            }
        })?;
        Ok(results)
    }

    /// Run a search and return the first entry for which `f` returns `Some`.
    ///
    /// `f` is a `Fn` closure called for each matching entry in order.  The
    /// search stops considering further entries once the first `Some` value is
    /// produced (remaining entries are still visited by DS, but `f` is not
    /// called for them).
    ///
    /// # Errors
    ///
    /// Returns `Err(LDAPError)` if the search operation fails.
    ///
    /// Like [`Search::collect`], `f` must be `Fn` (not `FnMut`) because it is
    /// called from within a `FnMut` closure inside [`Search::for_each`].
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let host: Option<OwnedEntry> = Search::find_first(
    ///     &base_sdn, SearchScope::Subtree, "(fqdn=web.example.com)",
    ///     plugin_id(),
    ///     |e| Some(e.dup()),
    /// )?;
    /// ```
    pub fn find_first<T, F>(
        base: &SdnRef,
        scope: SearchScope,
        filter: &str,
        plugin_id: PluginIdRef,
        f: F,
    ) -> Result<Option<T>, LDAPError>
    where
        F: Fn(&EntryRef) -> Option<T>,
    {
        let mut found: Option<T> = None;
        Self::for_each(base, scope, filter, plugin_id, |e| {
            if found.is_none() {
                found = f(e);
            }
        })?;
        Ok(found)
    }

    /// Execute the search built by [`Search::new_map_entry`].
    ///
    /// Consumes `self`, runs `slapi_search_internal_callback_pb`, and returns
    /// `Ok(SearchResult)` on success or `Err(LDAPError)` if the operation
    /// fails.  The `extern "C"` entry callback registered in
    /// `new_map_entry` is called by DS once per matching entry during
    /// this call.
    ///
    /// # Deprecated
    ///
    /// `execute` is the companion to the deprecated [`Search::new_map_entry`].
    /// New code should use [`Search::for_each`], [`Search::collect`], or
    /// [`Search::find_first`], which combine setup and execution in a single
    /// call and do not require a raw `extern "C"` callback.
    ///
    /// # Errors
    ///
    /// Returns `Err(LDAPError)` if the search operation fails.
    #[allow(deprecated)]
    pub fn execute(self) -> Result<SearchResult, LDAPError> {
        // Deconstruct self
        let Search {
            mut pb,
            filter: _filter,
            stype,
        } = self;

        // run the search based on the type.
        match stype {
            SearchType::InternalMapEntry(mapfn, cbdata) => unsafe {
                slapi_search_internal_callback_pb(
                    pb.deref().as_ptr(),
                    cbdata,
                    std::ptr::null(),
                    mapfn as *const libc::c_void,
                    std::ptr::null(),
                );
            },
        }

        // now check the result, and map to what we need.
        let result = pb.get_op_result();

        match result {
            0 => Ok(SearchResult { _pb: pb }),
            _e => Err(LDAPError::from(result)),
        }
    }
}
