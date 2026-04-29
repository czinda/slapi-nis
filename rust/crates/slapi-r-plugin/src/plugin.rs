//! Core plugin registration and the [`SlapiPlugin3`] trait.
//!
//! Plugin crates implement [`SlapiPlugin3`] and then invoke the
//! [`slapi_r_plugin_hooks!`] macro, which generates the `extern "C"`
//! `_plugin_init` entry point and all required trampolines.
//!
//! [`slapi_r_plugin_hooks!`]: crate::macros

use crate::constants::{PluginType, PLUGIN_DEFAULT_PRECEDENCE};
use crate::dn::Sdn;
use crate::entry::EntryRef;
use crate::error::LDAPError;
use crate::error::PluginError;
use crate::ffi;
use crate::pblock::PblockRef;
use crate::task::Task;
use libc;
use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

extern "C" {
    /// Low-level SLAPI registration function.
    ///
    /// DS registers a sub-plugin (or a top-level plugin) of `plugintype` with
    /// the given name, init-function symbol string, and init-function pointer.
    /// `group_identity` links this plugin to a parent so they share
    /// enabled/disabled state; pass `NULL` for an independent plugin.
    /// `precedence` controls invocation order relative to other plugins of the
    /// same type (lower value = earlier call).
    ///
    /// Returns 0 on success, non-zero on failure.
    fn slapi_register_plugin_ext(
        plugintype: *const c_char,
        enabled: i32,
        initsymbol: *const c_char,
        initfunc: *const libc::c_void,
        name: *const c_char,
        argv: *const *const c_char,
        group_identity: *const libc::c_void,
        precedence: i32,
    ) -> i32;
}

/// An opaque token that identifies this plugin to Directory Server.
///
/// DS sets the plugin identity value in the init pblock (`SLAPI_PLUGIN_IDENTITY`,
/// slot 232) during `_plugin_init`.  The [`slapi_r_plugin_hooks!`] macro
/// captures it into a `static mut *const c_void` named `<prefix>_PLUGINID` and
/// exposes it through the generated `plugin_id() -> PluginIdRef` function.
///
/// Pass `plugin_id()` to every [`crate::search::Search`],
/// [`crate::modify::Modify`], and [`crate::search::Search::get_entry`] call so
/// that DS access-control and audit logging work correctly.
///
/// # Pitfall
///
/// DS does **not** set `SLAPI_PLUGIN_IDENTITY` on the pblock passed to
/// [`SlapiPlugin3::start`] or [`SlapiPlugin3::close`].  Calling
/// `pb.get_plugin_identity()` in those lifecycle methods returns `NULL`, causing
/// any subsequent internal LDAP operation to fail with "Component identity is
/// NULL" / error 53.  Always use `plugin_id()` (the macro-generated helper) for
/// internal operations inside lifecycle methods.
///
/// [`slapi_r_plugin_hooks!`]: crate::macros
#[derive(Copy, Clone)]
pub struct PluginIdRef {
    /// The raw `*const c_void` identity pointer received from DS.
    ///
    /// # Safety
    ///
    /// This pointer is valid for the lifetime of the DS process.  It must only
    /// be read, never written, and must not be freed.
    pub raw_pid: *const libc::c_void,
}

// SAFETY: `raw_pid` is a process-lifetime read-only pointer set once during
// plugin initialisation and never mutated.  It is safe to reference from any
// thread after plugin startup.
unsafe impl Send for PluginIdRef {}
// SAFETY: same reasoning — the pointed-to memory is immutable after init.
unsafe impl Sync for PluginIdRef {}

/// Register a new top-level DS plugin with default precedence.
///
/// Calls [`register_plugin_ext_group`] with `group_identity = NULL`, creating
/// an independent plugin that is not linked to any parent.
///
/// # Parameters
///
/// - `ptype` — The DS plugin type (e.g. [`PluginType::PreOperation`]).
/// - `plugname` — Human-readable plugin name; used as the DS config entry `cn`.
/// - `initfnname` — The `nsslapd-pluginInitfunc` symbol name DS will call.
/// - `initfn` — The actual init function pointer.
///
/// Returns 0 on success; non-zero on failure (bad plugin type, name with
/// interior NUL, or DS rejecting the registration).
///
/// # Safety
///
/// `initfn` must be a valid function pointer that SLAPI will call during
/// plugin initialisation. The function must have program lifetime.
pub unsafe fn register_plugin_ext(
    ptype: PluginType,
    plugname: &str,
    initfnname: &str,
    initfn: extern "C" fn(*const libc::c_void) -> i32,
) -> i32 {
    register_plugin_ext_group(ptype, plugname, initfnname, initfn, ptr::null())
}

/// Register a DS plugin and optionally link it to a parent via `group_identity`.
///
/// This is the low-level registration primitive called by both
/// [`register_plugin_ext`] and the [`slapi_r_plugin_hooks!`] macro when a
/// plugin needs sub-plugins (e.g. for `internalpreoperation` or
/// `postoperation` hooks that cannot be registered in the same init pblock as
/// `preoperation` hooks).
///
/// # Parameters
///
/// - `ptype` — DS plugin type string (see [`PluginType`]).
/// - `plugname` — Human-readable plugin name / config entry `cn`.
/// - `initfnname` — Symbol name DS will record as `nsslapd-pluginInitfunc`.
/// - `initfn` — Init function pointer; DS calls this during startup.
/// - `group_identity` — Pass the parent plugin's identity pointer to link this
///   sub-plugin to the parent's enabled/disabled state, or `NULL` for an
///   independent plugin.
///
/// Returns 0 on success; non-zero on failure.
///
/// # DS registration rule
///
/// DS restricts which pblock slots a plugin type may write during its own init.
/// A `preoperation` init pblock only accepts preoperation slots.  Attempting
/// to register an `internalpreoperation` or `postoperation` hook directly in a
/// `preoperation` init pblock causes `slapi_pblock_set` to return non-zero and
/// the init to fail.  Use this function to create a linked sub-plugin with the
/// correct `ptype` instead — the sub-plugin's own init pblock accepts the
/// matching slot range.
///
/// # Safety
///
/// `initfn` must be a valid function pointer with program lifetime. If
/// `group_identity` is non-null it must point to a SLAPI plugin identity
/// value that outlives the registered sub-plugin.
///
/// [`slapi_r_plugin_hooks!`]: crate::macros
pub unsafe fn register_plugin_ext_group(
    ptype: PluginType,
    plugname: &str,
    initfnname: &str,
    initfn: extern "C" fn(*const libc::c_void) -> i32,
    group_identity: *const libc::c_void,
) -> i32 {
    let Ok(c_plugname) = CString::new(plugname) else {
        return 1;
    };
    let Ok(c_initfnname) = CString::new(initfnname) else {
        return 1;
    };
    let argv = [c_plugname.as_ptr(), ptr::null()];
    let value_ptr: *const libc::c_void = initfn as *const libc::c_void;

    unsafe {
        slapi_register_plugin_ext(
            ptype.to_char_ptr(),
            1,
            c_initfnname.as_ptr(),
            value_ptr,
            c_plugname.as_ptr(),
            std::ptr::addr_of!(argv).cast::<*const c_char>(),
            group_identity,
            PLUGIN_DEFAULT_PRECEDENCE,
        )
    }
}

/// Register a DS plugin linked to a parent via `group_identity`, without
/// specifying a plugin precedence.
///
/// This wraps `slapi_register_plugin` (the 7-argument form) which does not
/// carry a precedence parameter.  Use this when registering sub-plugins from
/// a parent plugin's `plugin_init` — the sub-plugin's enabled/disabled state
/// is tied to the parent via `group_identity`.
///
/// # Parameters
///
/// - `ptype` — DS plugin type string (see [`PluginType`]).
/// - `plugname` — Human-readable sub-plugin name / config entry `cn`.
/// - `initfnname` — Symbol name DS will record as `nsslapd-pluginInitfunc`.
/// - `initfn` — Init function pointer; DS calls this for the sub-plugin.
/// - `group_identity` — The parent plugin identity from `plugin_id().raw_pid`.
///
/// Returns 0 on success; non-zero on failure.
///
/// # Safety
///
/// `initfn` must be a valid `extern "C"` function pointer with program
/// lifetime.  `group_identity` must be a valid SLAPI plugin identity pointer
/// that outlives the registered sub-plugin (typically the parent's
/// `plugin_id().raw_pid`).
pub unsafe fn register_plugin_group(
    ptype: PluginType,
    plugname: &str,
    initfnname: &str,
    initfn: extern "C" fn(*const libc::c_void) -> i32,
    group_identity: *const libc::c_void,
) -> i32 {
    // SAFETY: caller guarantees `initfn` is a valid `extern "C"` function pointer
    // with program lifetime, and `group_identity` is a valid SLAPI plugin identity
    // pointer that outlives this plugin (or NULL).  `ptype.to_char_ptr()` returns
    // a pointer to a `'static` byte array.
    let Ok(c_plugname) = CString::new(plugname) else {
        return 1;
    };
    let Ok(c_initfnname) = CString::new(initfnname) else {
        return 1;
    };
    let value_ptr: *const libc::c_void = initfn as *const libc::c_void;
    ffi::slapi_register_plugin(
        ptype.to_char_ptr(),
        1,
        c_initfnname.as_ptr(),
        value_ptr,
        c_plugname.as_ptr(),
        ptr::null(),
        group_identity,
    )
}

/// Register an LDAP control OID as supported by this plugin.
///
/// Calls `slapi_register_supported_control` so that DS advertises the control
/// in the root DSE `supportedControl` attribute.
///
/// `oid` is the control OID string.  `ops` is a bitmask of
/// `SLAPI_OPERATION_*` flags (e.g. `SLAPI_OPERATION_BIND`) indicating which
/// LDAP operations may carry this control.
///
/// # Panics
///
/// Panics if `oid` contains an interior NUL byte (which is invalid in OID strings).
pub fn register_supported_control(oid: &str, ops: u32) {
    // A NUL byte inside an OID string is a programming error — OIDs are
    // dotted-decimal ASCII and can never contain NUL.  Panic immediately so
    // the bug is caught at development time rather than silently ignored.
    let c_oid = CString::new(oid).expect("OID must not contain interior NUL bytes");
    // SAFETY: `c_oid` is a valid NUL-terminated C string with sufficient
    // lifetime (lives until the end of this call).  `slapi_register_supported_control`
    // copies the OID string internally, so no lifetime extension is needed.
    unsafe { ffi::slapi_register_supported_control(c_oid.as_ptr(), ops) }
}

/// Register a per-object-type extension with DS.
///
/// This is the safe wrapper around `slapi_register_object_extension`.  It
/// lets a plugin attach arbitrary per-operation (or per-connection, etc.)
/// data to DS-managed objects.  DS calls `constructor` when a new object is
/// created and `destructor` when it is freed.
///
/// On success, DS fills `object_type` and `handle` with opaque integers used
/// in subsequent `slapi_get_object_extension` calls.
///
/// # Parameters
///
/// - `pluginname` — The plugin name (used as a namespace key by DS).
/// - `objectname` — The DS object type name, e.g. `"Operation"`.
/// - `constructor` — Called by DS to initialise the extension; return the
///   allocated extension pointer (or null on OOM).
/// - `destructor` — Called by DS to free the extension.
/// - `object_type` — Filled by DS with the opaque object-type index.
/// - `handle` — Filled by DS with the opaque extension handle.
///
/// Returns 0 on success; non-zero on failure.
///
/// # Safety
///
/// `constructor` and `destructor` must be valid `extern "C"` function
/// pointers with program lifetime.
pub unsafe fn register_object_extension(
    pluginname: &str,
    objectname: &str,
    constructor: extern "C" fn(*const libc::c_void, *const libc::c_void) -> *const libc::c_void,
    destructor: extern "C" fn(*const libc::c_void, *const libc::c_void, *const libc::c_void),
    object_type: &mut i32,
    handle: &mut i32,
) -> i32 {
    // SAFETY: caller guarantees `constructor` and `destructor` are valid `extern "C"`
    // function pointers with program lifetime.  `object_type` and `handle` are
    // exclusive `&mut i32` references so casting to `*mut i32` is valid.
    let Ok(c_plugname) = CString::new(pluginname) else {
        return 1;
    };
    let Ok(c_objname) = CString::new(objectname) else {
        return 1;
    };
    ffi::slapi_register_object_extension(
        c_plugname.as_ptr(),
        c_objname.as_ptr(),
        constructor,
        destructor,
        object_type as *mut i32,
        handle as *mut i32,
    )
}

/// The central interface that every 389-ds plugin must implement.
///
/// Implement this trait on a unit struct, then pass it to the
/// [`slapi_r_plugin_hooks!`] macro to generate all required DS entry points.
///
/// # Lifecycle
///
/// DS calls the generated init entry point (`<prefix>_plugin_init`) at
/// startup.  The macro calls [`SlapiPlugin3::plugin_init`] first, then
/// registers whichever hooks returned `true` from their guard methods.
/// After all plugins are initialised, DS calls the generated `start`
/// trampoline which invokes [`SlapiPlugin3::start`].  On shutdown, DS calls
/// the `close` trampoline which invokes [`SlapiPlugin3::close`].
///
/// # Hook guards
///
/// For each optional hook there is a paired guard method (`has_*`) that
/// returns `bool`.  All guards default to `false`.  Override the guard to
/// `true` and override the matching hook method to enable that hook.  Hook
/// methods that are never enabled need not be overridden; they default to
/// `Err(PluginError::Unimplemented)`, which will never be reached.
///
/// # Sub-plugin registration
///
/// DS restricts which pblock slots each plugin type may write during its own
/// init.  When `has_internal_pre_*()` or `has_post_*()` returns `true`, the
/// macro automatically calls [`register_plugin_ext_group`] to create a child
/// sub-plugin of type `internalpreoperation` or `postoperation`, linked to the
/// parent by the parent's identity pointer so they share enabled/disabled state.
///
/// # Required methods
///
/// [`start`] and [`close`] have no default and **must** be implemented.
///
/// [`start`]: SlapiPlugin3::start
/// [`close`]: SlapiPlugin3::close
/// [`slapi_r_plugin_hooks!`]: crate::macros
pub trait SlapiPlugin3 {
    // We require a newer rust for default associated types.
    // type TaskData = ();
    /// Opaque data produced by [`task_validate`] and consumed by [`task_handler`].
    ///
    /// Set to `()` for plugins that do not use the task subsystem.
    ///
    /// [`task_validate`]: SlapiPlugin3::task_validate
    /// [`task_handler`]: SlapiPlugin3::task_handler
    type TaskData;

    // ── pre-operation hooks ────────────────────────────────────────────────

    /// Returns `true` if this plugin handles the `pre_search` hook.
    ///
    /// When `true`, the macro registers `SLAPI_PLUGIN_PRE_SEARCH_FN` in the
    /// `preoperation` sub-plugin init pblock.  The hook fires before each
    /// client-visible LDAP search and may synthesize virtual entries by calling
    /// [`PblockRef::send_search_entry`].
    #[must_use]
    fn has_pre_search() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `pre_compare` hook.
    ///
    /// When `true`, the macro registers `SLAPI_PLUGIN_PRE_COMPARE_FN` in the
    /// `preoperation` sub-plugin init pblock.
    #[must_use]
    fn has_pre_compare() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `pre_extop` hook.
    ///
    /// This is the **pre-operation** hook that fires before any extended
    /// operation is dispatched.  It is distinct from [`has_extop`], which
    /// makes the plugin the *handler* for a specific extended operation OID.
    ///
    /// When `true`, the macro registers `SLAPI_PLUGIN_PRE_EXTOP_FN` in the
    /// `preoperation` sub-plugin init pblock.
    ///
    /// [`has_extop`]: SlapiPlugin3::has_extop
    #[must_use]
    fn has_pre_extop() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `pre_bind` hook.
    #[must_use]
    fn has_pre_bind() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `pre_add` hook.
    #[must_use]
    fn has_pre_add() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `pre_modify` hook.
    #[must_use]
    fn has_pre_modify() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `pre_modrdn` hook.
    #[must_use]
    fn has_pre_modrdn() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `pre_delete` hook.
    #[must_use]
    fn has_pre_delete() -> bool {
        false
    }

    // ── internal pre-operation hooks ───────────────────────────────────────

    /// Returns `true` if this plugin handles the `internal_pre_add` hook.
    ///
    /// When `true`, the macro creates an `internalpreoperation` sub-plugin.
    #[must_use]
    fn has_internal_pre_add() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `internal_pre_modify` hook.
    ///
    /// When `true`, the macro creates an `internalpreoperation` sub-plugin.
    #[must_use]
    fn has_internal_pre_modify() -> bool {
        false
    }

    // ── backend pre-operation hooks (bepreoperation) ───────────────────────

    /// Returns `true` if this plugin handles the `be_pre_add` hook.
    #[must_use]
    fn has_be_pre_add() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `be_pre_modify` hook.
    #[must_use]
    fn has_be_pre_modify() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `be_pre_modrdn` hook.
    #[must_use]
    fn has_be_pre_modrdn() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `be_pre_delete` hook.
    #[must_use]
    fn has_be_pre_delete() -> bool {
        false
    }

    // ── backend-transaction pre-operation hooks ────────────────────────────

    /// Returns `true` if this plugin handles the `betxn_pre_modify` hook.
    #[must_use]
    fn has_betxn_pre_modify() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `betxn_pre_add` hook.
    #[must_use]
    fn has_betxn_pre_add() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `betxn_pre_modrdn` hook.
    #[must_use]
    fn has_betxn_pre_modrdn() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `betxn_pre_delete` hook.
    #[must_use]
    fn has_betxn_pre_delete() -> bool {
        false
    }

    // ── post-operation hooks ───────────────────────────────────────────────

    /// Returns `true` if this plugin handles the `post_bind` hook.
    #[must_use]
    fn has_post_bind() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `post_add` hook.
    ///
    /// When `true`, the macro creates a `postoperation` sub-plugin.
    #[must_use]
    fn has_post_add() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `post_modify` hook.
    ///
    /// When `true`, the macro creates a `postoperation` sub-plugin.
    #[must_use]
    fn has_post_modify() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `post_modrdn` hook.
    ///
    /// When `true`, the macro creates a `postoperation` sub-plugin.
    #[must_use]
    fn has_post_modrdn() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `post_delete` hook.
    ///
    /// When `true`, the macro creates a `postoperation` sub-plugin.
    #[must_use]
    fn has_post_delete() -> bool {
        false
    }

    // ── internal post-operation hooks ──────────────────────────────────────

    /// Returns `true` if this plugin handles the `internal_post_add` hook.
    #[must_use]
    fn has_internal_post_add() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `internal_post_modify` hook.
    #[must_use]
    fn has_internal_post_modify() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `internal_post_modrdn` hook.
    #[must_use]
    fn has_internal_post_modrdn() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `internal_post_delete` hook.
    #[must_use]
    fn has_internal_post_delete() -> bool {
        false
    }

    // ── backend post-operation hooks (bepostoperation) ─────────────────────

    /// Returns `true` if this plugin handles the `be_post_add` hook.
    #[must_use]
    fn has_be_post_add() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `be_post_modify` hook.
    #[must_use]
    fn has_be_post_modify() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `be_post_modrdn` hook.
    #[must_use]
    fn has_be_post_modrdn() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `be_post_delete` hook.
    #[must_use]
    fn has_be_post_delete() -> bool {
        false
    }

    // ── backend-txn post-operation hooks (betxnpostoperation) ─────────────

    /// Returns `true` if this plugin handles the `betxn_post_add` hook.
    #[must_use]
    fn has_betxn_post_add() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `betxn_post_modify` hook.
    #[must_use]
    fn has_betxn_post_modify() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `betxn_post_modrdn` hook.
    #[must_use]
    fn has_betxn_post_modrdn() -> bool {
        false
    }

    /// Returns `true` if this plugin handles the `betxn_post_delete` hook.
    #[must_use]
    fn has_betxn_post_delete() -> bool {
        false
    }

    // ── extended operation ─────────────────────────────────────────────────

    /// Returns `true` if this plugin handles extended operations.
    ///
    /// The OID list must be registered in [`plugin_init`] via
    /// `pb.register_extop_oidlist(…)`.
    ///
    /// [`plugin_init`]: SlapiPlugin3::plugin_init
    #[must_use]
    fn has_extop() -> bool {
        false
    }

    /// Handle an incoming LDAP extended operation.
    ///
    /// Unlike other hooks, this returns `i32` directly so that the handler can
    /// return `SLAPI_PLUGIN_EXTENDED_SENT_RESULT` (-1) to signal that it has
    /// already sent the result via `slapi_send_ldap_result`.
    /// Return 0 for success with no explicit result, or a positive LDAP error
    /// code to have DS send the error automatically.
    fn extop(_pb: &mut PblockRef) -> i32 {
        0
    }

    // ── task / password-storage / other ───────────────────────────────────

    /// Returns the task handler name to register, or `None` to skip task support.
    ///
    /// When `Some("task-name")` is returned, the macro registers a DS task
    /// handler under that name.  Implement [`task_validate`] and
    /// [`task_handler`] to perform actual work.
    ///
    /// [`task_validate`]: SlapiPlugin3::task_validate
    /// [`task_handler`]: SlapiPlugin3::task_handler
    #[must_use]
    fn has_task_handler() -> Option<&'static str> {
        None
    }

    /// Returns `true` if this plugin provides a password storage scheme.
    ///
    /// When `true`, implement [`pwd_scheme_name`], [`pwd_storage_encrypt`], and
    /// [`pwd_storage_compare`].
    ///
    /// [`pwd_scheme_name`]: SlapiPlugin3::pwd_scheme_name
    /// [`pwd_storage_encrypt`]: SlapiPlugin3::pwd_storage_encrypt
    /// [`pwd_storage_compare`]: SlapiPlugin3::pwd_storage_compare
    #[must_use]
    fn has_pwd_storage() -> bool {
        false
    }

    // ── lifecycle ─────────────────────────────────────────────────────────

    /// Called once from `_plugin_init` after the plugin identity is captured.
    ///
    /// The pblock passed here is the **init pblock** — it has
    /// `SLAPI_PLUGIN_CONFIG_ENTRY` (slot 52) set, making this the right place
    /// to read per-plugin configuration attributes (e.g. `nsslapd-basedn`).
    ///
    /// Return `Err` to abort plugin registration.  The default implementation
    /// is a no-op so existing plugins need not override it.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn plugin_init(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Ok(())
    }

    /// Called after all plugins are initialised; perform runtime setup here.
    ///
    /// This is the correct place to open connections, read runtime config, or
    /// perform internal LDAP searches.
    ///
    /// # Pitfall
    ///
    /// The pblock passed to `start` does **not** carry `SLAPI_PLUGIN_IDENTITY`.
    /// Use `plugin_id()` (the macro-generated helper) rather than
    /// `pb.get_plugin_identity()` for any internal LDAP operations.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn start(_pb: &mut PblockRef) -> Result<(), PluginError>;

    /// Called at server shutdown; release all resources held by the plugin.
    ///
    /// # Pitfall
    ///
    /// Same pitfall as [`start`]: the pblock does not carry the plugin identity.
    /// Use `plugin_id()` for any internal LDAP operations in this method.
    ///
    /// [`start`]: SlapiPlugin3::start
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn close(_pb: &mut PblockRef) -> Result<(), PluginError>;

    // ── pre-operation implementations ──────────────────────────────────────

    /// Called before a client search operation is processed.
    ///
    /// Enable with [`has_pre_search`] returning `true`.  The hook may inject
    /// synthetic entries via [`PblockRef::send_search_entry`] and return
    /// `Ok(())` to allow the backend to also run, or call
    /// [`PblockRef::reject_unwilling`] after sending entries to suppress it.
    ///
    /// [`has_pre_search`]: SlapiPlugin3::has_pre_search
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pre_search(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a client compare operation is processed.
    ///
    /// Enable with [`has_pre_compare`] returning `true`.
    ///
    /// [`has_pre_compare`]: SlapiPlugin3::has_pre_compare
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pre_compare(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before any extended operation is dispatched.
    ///
    /// Enable with [`has_pre_extop`] returning `true`.  This fires before the
    /// extop handler and may reject the operation.  It is distinct from
    /// [`extop`], which is the handler for a specific OID.
    ///
    /// [`has_pre_extop`]: SlapiPlugin3::has_pre_extop
    /// [`extop`]: SlapiPlugin3::extop
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pre_extop(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a client bind operation is processed.
    ///
    /// Enable with [`has_pre_bind`] returning `true`.
    ///
    /// [`has_pre_bind`]: SlapiPlugin3::has_pre_bind
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pre_bind(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a client add operation is processed.
    ///
    /// Enable with [`has_pre_add`] returning `true`.
    ///
    /// [`has_pre_add`]: SlapiPlugin3::has_pre_add
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pre_add(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a client modify operation is processed.
    ///
    /// Enable with [`has_pre_modify`] returning `true`.
    ///
    /// [`has_pre_modify`]: SlapiPlugin3::has_pre_modify
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pre_modify(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a client `ModRDN` (rename) operation is processed.
    ///
    /// Enable with [`has_pre_modrdn`] returning `true`.
    ///
    /// [`has_pre_modrdn`]: SlapiPlugin3::has_pre_modrdn
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pre_modrdn(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a client delete operation is processed.
    ///
    /// Enable with [`has_pre_delete`] returning `true`.
    ///
    /// [`has_pre_delete`]: SlapiPlugin3::has_pre_delete
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pre_delete(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    // ── internal pre-operation implementations ─────────────────────────────

    /// Called before an internal (plugin-generated) add operation.
    ///
    /// Enable with [`has_internal_pre_add`] returning `true`.
    ///
    /// [`has_internal_pre_add`]: SlapiPlugin3::has_internal_pre_add
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn internal_pre_add(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before an internal (plugin-generated) modify operation.
    ///
    /// Enable with [`has_internal_pre_modify`] returning `true`.
    ///
    /// [`has_internal_pre_modify`]: SlapiPlugin3::has_internal_pre_modify
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn internal_pre_modify(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    // ── backend pre-operation implementations ──────────────────────────────

    /// Called before an add reaches the backend.
    ///
    /// Enable with [`has_be_pre_add`] returning `true`.
    ///
    /// [`has_be_pre_add`]: SlapiPlugin3::has_be_pre_add
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn be_pre_add(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a modify reaches the backend.
    ///
    /// Enable with [`has_be_pre_modify`] returning `true`.
    ///
    /// [`has_be_pre_modify`]: SlapiPlugin3::has_be_pre_modify
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn be_pre_modify(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a `ModRDN` reaches the backend.
    ///
    /// Enable with [`has_be_pre_modrdn`] returning `true`.
    ///
    /// [`has_be_pre_modrdn`]: SlapiPlugin3::has_be_pre_modrdn
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn be_pre_modrdn(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called before a delete reaches the backend.
    ///
    /// Enable with [`has_be_pre_delete`] returning `true`.
    ///
    /// [`has_be_pre_delete`]: SlapiPlugin3::has_be_pre_delete
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn be_pre_delete(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    // ── backend-transaction pre-operation implementations ──────────────────

    /// Called inside a backend transaction before a modify is committed.
    ///
    /// Enable with [`has_betxn_pre_modify`] returning `true`.
    ///
    /// [`has_betxn_pre_modify`]: SlapiPlugin3::has_betxn_pre_modify
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn betxn_pre_modify(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called inside a backend transaction before an add is committed.
    ///
    /// Enable with [`has_betxn_pre_add`] returning `true`.
    ///
    /// [`has_betxn_pre_add`]: SlapiPlugin3::has_betxn_pre_add
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn betxn_pre_add(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called inside a backend transaction before a `ModRDN` is committed.
    ///
    /// Enable with [`has_betxn_pre_modrdn`] returning `true`.
    ///
    /// [`has_betxn_pre_modrdn`]: SlapiPlugin3::has_betxn_pre_modrdn
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn betxn_pre_modrdn(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called inside a backend transaction before a delete is committed.
    ///
    /// Enable with [`has_betxn_pre_delete`] returning `true`.
    ///
    /// [`has_betxn_pre_delete`]: SlapiPlugin3::has_betxn_pre_delete
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn betxn_pre_delete(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    // ── post-operation implementations ─────────────────────────────────────

    /// Called after a client bind operation completes.
    ///
    /// Enable with [`has_post_bind`] returning `true`.
    ///
    /// [`has_post_bind`]: SlapiPlugin3::has_post_bind
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn post_bind(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after a client add operation completes.
    ///
    /// Enable with [`has_post_add`] returning `true`.
    /// Use `pb.get_post_op_entryref()` to access the committed entry.
    ///
    /// [`has_post_add`]: SlapiPlugin3::has_post_add
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn post_add(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after a client modify operation completes.
    ///
    /// Enable with [`has_post_modify`] returning `true`.
    ///
    /// [`has_post_modify`]: SlapiPlugin3::has_post_modify
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn post_modify(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after a client `ModRDN` (rename) operation completes.
    ///
    /// Enable with [`has_post_modrdn`] returning `true`.
    ///
    /// [`has_post_modrdn`]: SlapiPlugin3::has_post_modrdn
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn post_modrdn(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after a client delete operation completes.
    ///
    /// Enable with [`has_post_delete`] returning `true`.
    ///
    /// [`has_post_delete`]: SlapiPlugin3::has_post_delete
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn post_delete(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    // ── internal post-operation implementations ────────────────────────────

    /// Called after an internal add operation completes.
    ///
    /// Enable with [`has_internal_post_add`] returning `true`.
    ///
    /// [`has_internal_post_add`]: SlapiPlugin3::has_internal_post_add
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn internal_post_add(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after an internal modify operation completes.
    ///
    /// Enable with [`has_internal_post_modify`] returning `true`.
    ///
    /// [`has_internal_post_modify`]: SlapiPlugin3::has_internal_post_modify
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn internal_post_modify(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after an internal `ModRDN` operation completes.
    ///
    /// Enable with [`has_internal_post_modrdn`] returning `true`.
    ///
    /// [`has_internal_post_modrdn`]: SlapiPlugin3::has_internal_post_modrdn
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn internal_post_modrdn(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after an internal delete operation completes.
    ///
    /// Enable with [`has_internal_post_delete`] returning `true`.
    ///
    /// [`has_internal_post_delete`]: SlapiPlugin3::has_internal_post_delete
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn internal_post_delete(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    // ── backend post-operation implementations ─────────────────────────────

    /// Called after an add reaches the backend.
    ///
    /// Enable with [`has_be_post_add`] returning `true`.
    ///
    /// [`has_be_post_add`]: SlapiPlugin3::has_be_post_add
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn be_post_add(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after a modify reaches the backend.
    ///
    /// Enable with [`has_be_post_modify`] returning `true`.
    ///
    /// [`has_be_post_modify`]: SlapiPlugin3::has_be_post_modify
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn be_post_modify(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after a `ModRDN` reaches the backend.
    ///
    /// Enable with [`has_be_post_modrdn`] returning `true`.
    ///
    /// [`has_be_post_modrdn`]: SlapiPlugin3::has_be_post_modrdn
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn be_post_modrdn(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called after a delete reaches the backend.
    ///
    /// Enable with [`has_be_post_delete`] returning `true`.
    ///
    /// [`has_be_post_delete`]: SlapiPlugin3::has_be_post_delete
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn be_post_delete(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    // ── backend-txn post-operation implementations ─────────────────────────

    /// Called inside a backend transaction after an add is committed.
    ///
    /// Enable with [`has_betxn_post_add`] returning `true`.
    ///
    /// [`has_betxn_post_add`]: SlapiPlugin3::has_betxn_post_add
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn betxn_post_add(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called inside a backend transaction after a modify is committed.
    ///
    /// Enable with [`has_betxn_post_modify`] returning `true`.
    ///
    /// [`has_betxn_post_modify`]: SlapiPlugin3::has_betxn_post_modify
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn betxn_post_modify(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called inside a backend transaction after a `ModRDN` is committed.
    ///
    /// Enable with [`has_betxn_post_modrdn`] returning `true`.
    ///
    /// [`has_betxn_post_modrdn`]: SlapiPlugin3::has_betxn_post_modrdn
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn betxn_post_modrdn(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Called inside a backend transaction after a delete is committed.
    ///
    /// Enable with [`has_betxn_post_delete`] returning `true`.
    ///
    /// [`has_betxn_post_delete`]: SlapiPlugin3::has_betxn_post_delete
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn betxn_post_delete(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Validate a DS task entry before the task is dispatched.
    ///
    /// Called when DS receives a task add under the plugin's task subtree.
    /// Return `Ok(data)` where `data` is the parsed [`TaskData`] the handler
    /// will receive, or `Err(LDAPError)` to reject the task.
    ///
    /// The default rejects all tasks with [`LDAPError::Other`].
    ///
    /// [`TaskData`]: SlapiPlugin3::TaskData
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn task_validate(_e: &EntryRef) -> Result<Self::TaskData, LDAPError> {
        Err(LDAPError::Other)
    }

    /// Return the backend DN hint for a task, or `None` to use the default.
    ///
    /// DS uses this to select the backend that will handle the task operation.
    /// The default returns `None`.
    fn task_be_dn_hint(_data: &Self::TaskData) -> Option<Sdn> {
        None
    }

    /// Execute a validated task.
    ///
    /// Called on a worker thread after [`task_validate`] succeeds.  `data` is
    /// the value returned by `task_validate`.  Return `Ok(data)` on success or
    /// `Err(PluginError)` to report a failure.
    ///
    /// The default returns [`PluginError::Unimplemented`].
    ///
    /// [`task_validate`]: SlapiPlugin3::task_validate
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn task_handler(_task: &Task, _data: Self::TaskData) -> Result<Self::TaskData, PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// The `{SCHEME}` name used in userPassword values for this storage plugin.
    ///
    /// Must be implemented when [`has_pwd_storage`] returns `true`.
    /// Panics (via `unreachable!`) when called on a plugin that does not
    /// override it.
    ///
    /// [`has_pwd_storage`]: SlapiPlugin3::has_pwd_storage
    #[must_use]
    fn pwd_scheme_name() -> &'static str {
        panic!("Unimplemented pwd_scheme_name for password storage plugin")
    }

    /// Encrypt (hash) a cleartext password into the scheme's encoded form.
    ///
    /// Must be implemented when [`has_pwd_storage`] returns `true`.
    /// The default returns [`PluginError::Unimplemented`].
    ///
    /// [`has_pwd_storage`]: SlapiPlugin3::has_pwd_storage
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pwd_storage_encrypt(_cleartext: &str) -> Result<String, PluginError> {
        Err(PluginError::Unimplemented)
    }

    /// Compare a cleartext password against an already-encrypted value.
    ///
    /// Returns `Ok(true)` if the cleartext matches, `Ok(false)` if it does not,
    /// or `Err(PluginError)` on failure.
    ///
    /// Must be implemented when [`has_pwd_storage`] returns `true`.
    /// The default returns [`PluginError::Unimplemented`].
    ///
    /// [`has_pwd_storage`]: SlapiPlugin3::has_pwd_storage
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::Unimplemented)` by default; implementations
    /// may return other [`PluginError`] variants to signal specific failures.
    fn pwd_storage_compare(_cleartext: &str, _encrypted: &str) -> Result<bool, PluginError> {
        Err(PluginError::Unimplemented)
    }
}
