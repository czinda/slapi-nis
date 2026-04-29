//! Code-generation macros for SLAPI plugin crates.
//!
//! This module provides three categories of macros:
//!
//! ## Logging
//!
//! | Macro | Purpose |
//! |-------|---------|
//! | [`crate::log_error!`] | Log at a given [`ErrorLevel`]; subsystem = `file!():line!()` |
//! | [`crate::log_error_fn!`] | Like `log_error!` but caller supplies the subsystem/function name |
//! | [`crate::log_error_ext!`] | Low-level primitive; accepts an explicit source string |
//!
//! ## Plugin entry-point generation
//!
//! | Macro | Purpose |
//! |-------|---------|
//! | [`crate::slapi_r_plugin_hooks!`] | Generate all DS entry points for a general-purpose plugin |
//! | [`crate::slapi_r_syntax_plugin_hooks!`] | Generate DS entry points for a syntax / matching-rule plugin |
//!
//! ## Search callback helpers
//!
//! | Macro | Purpose |
//! |-------|---------|
//! | [`crate::slapi_r_search_callback_mapfn!`] | Generate a named `extern "C"` callback for `Search::new_map_entry` |
//!
//! ## Plugin state utilities
//!
//! | Macro | Purpose |
//! |-------|---------|
//! | [`crate::with_plugin_state!`] | Lock a `Mutex<Option<S>>` and map over the inner state |
//!
//! [`ErrorLevel`]: crate::log::ErrorLevel

/// Low-level DS error-log primitive.
///
/// In normal builds (without the `test_log_direct` feature) this calls
/// [`log_error`](crate::log::log_error) and falls back to `eprintln!` if that
/// returns a [`LoggingError`](crate::error::LoggingError).
///
/// In test builds compiled with `feature = "test_log_direct"` the SLAPI logging
/// call is replaced by a plain `eprintln!("{source} -> {message}")`.  This lets
/// unit tests capture log output without a running Directory Server.
///
/// # Parameters
/// - `$level` — an [`ErrorLevel`](crate::log::ErrorLevel) variant.
/// - `$source` — any `impl Display` value identifying the subsystem (e.g. a
///   function name or `file!():line!()` string).
/// - `$($arg:tt)*` — `format!`-style message arguments.
///
/// Prefer [`crate::log_error!`] or [`crate::log_error_fn!`] over this macro; they fill in the
/// subsystem automatically.
#[macro_export]
#[cfg(not(feature = "test_log_direct"))]
macro_rules! log_error_ext {
    ($level:expr, $source:expr, $($arg:tt)*) => ({
        use std::fmt;
        match log_error(
            $level,
            $source.to_string(),
            format!("{}\n", fmt::format(format_args!($($arg)*)))
        ) {
            Ok(_) => {},
            Err(e) => {
                eprintln!("A logging error occurred {}, {} -> {:?}", file!(), line!(), e);
            }
        };
    })
}

/// Low-level DS error-log primitive (test-mode variant).
///
/// When the `test_log_direct` feature is enabled this definition replaces the
/// normal one.  Instead of calling `slapi_log_error` it writes directly to
/// standard error via `eprintln!`, allowing unit tests to observe log output
/// without a live Directory Server process.
///
/// See the non-feature variant above for the full parameter description.
#[macro_export]
#[cfg(feature = "test_log_direct")]
macro_rules! log_error_ext {
    ($level:expr, $source:expr, $($arg:tt)*) => ({
        use std::fmt;
        eprintln!("{} -> {}", $source, fmt::format(format_args!($($arg)*)));
    })
}

/// Write a DS error-log entry with the call site as the subsystem string.
///
/// Formats the call-site location as `"<file>:<line>"` and passes it to
/// [`crate::log_error_ext!`] together with the level and message.
///
/// # Parameters
/// - `$level` — an [`ErrorLevel`](crate::log::ErrorLevel) variant.
/// - `$($arg:tt)*` — `format!`-style message arguments.
///
/// # Example
/// ```rust,ignore
/// log_error!(ErrorLevel::Notice, "plugin started realm={}", realm);
/// log_error!(ErrorLevel::Warning, "unexpected entry: {:?}", dn);
/// ```
#[macro_export]
macro_rules! log_error {
    ($level:expr, $($arg:tt)*) => ({
        log_error_ext!($level, format!("{}:{}", file!(), line!()), $($arg)*)
    })
}

/// Write a DS error-log entry using a caller-supplied function name as the
/// subsystem string.
///
/// Passes `$funcname` directly to [`crate::log_error_ext!`] instead of deriving a
/// `file!():line!()` string.  Use this when you want a stable, human-readable
/// subsystem name in the DS error log rather than a source-code location.
///
/// # Parameters
/// - `$level` — an [`ErrorLevel`](crate::log::ErrorLevel) variant.
/// - `$funcname` — any `impl Display` function or subsystem identifier.
/// - `$($arg:tt)*` — `format!`-style message arguments.
///
/// # Example
/// ```rust,ignore
/// log_error_fn!(ErrorLevel::Error, "my_plugin_pre_add", "modify failed: {:?}", e);
/// ```
#[macro_export]
macro_rules! log_error_fn {
    ($level:expr, $funcname:expr, $($arg:tt)*) => ({
        log_error_ext!($level, $funcname, $($arg)*)
    })
}

/// Generate all DS entry-point symbols for a general-purpose SLAPI plugin.
///
/// Invoke once in the plugin crate's `lib.rs` (or a dedicated module) after
/// importing the `slapi_r_plugin` prelude:
///
/// ```rust,ignore
/// use slapi_r_plugin::prelude::*;
///
/// slapi_r_plugin_hooks!(ipa_uuid, IpaUuidPlugin);
///
/// // Legacy DS config entries reference the init symbol by a different name:
/// #[no_mangle]
/// pub extern "C" fn ipa_uuid_init(pb: *const libc::c_void) -> i32 {
///     ipa_uuid_plugin_init(pb)
/// }
/// ```
///
/// # Parameters
/// - `$mod_ident` — identifier prefix used for all generated symbols
///   (e.g. `ipa_uuid` → `ipa_uuid_plugin_init`, `ipa_uuid_PLUGINID`, …).
/// - `$hooks_ident` — the type that implements [`SlapiPlugin3`]; its
///   `has_*()` guard methods control which hook trampolines are registered.
///
/// # Generated symbols
///
/// Where `<prefix>` = `$mod_ident`:
///
/// | Symbol | Description |
/// |--------|-------------|
/// | `static mut <prefix>_PLUGINID` | Plugin identity set during `_plugin_init`; use `plugin_id()` to read it |
/// | `pub(crate) fn plugin_id() -> PluginIdRef` | Accessor for the stored plugin identity |
/// | `#[no_mangle] pub extern "C" fn <prefix>_plugin_init` | Primary DS entry point |
/// | `pub extern "C" fn <prefix>_plugin_start` | Lifecycle start hook |
/// | `pub extern "C" fn <prefix>_plugin_close` | Lifecycle close hook |
/// | Hook trampolines | One per enabled `has_*()` method (see table below) |
/// | Sub-plugin inits | `_internal_preop_init`, `_postop_init`, `_bepreoperation_init`, `_bepostoperation_init`, `_betxnpreoperation_init` |
/// | `pub extern "C" fn <prefix>_plugin_task_handler` | Task callback (when `has_task_handler()` returns `Some`) |
/// | `pub extern "C" fn <prefix>_plugin_task_destructor` | Blocks until task refcount reaches zero |
/// | `pub extern "C" fn <prefix>_plugin_pwd_storage_encrypt_fn` | Password encryption (when `has_pwd_storage()`) |
/// | `pub extern "C" fn <prefix>_plugin_pwd_storage_compare_fn` | Password comparison (when `has_pwd_storage()`) |
///
/// ## Hook trampolines
///
/// Each trampoline wraps the corresponding [`SlapiPlugin3`] method:
/// `Ok(()) → 0`, `Err(e) → { log_error!(…); 1 }`.
///
/// | Trampoline suffix | Hook family |
/// |-------------------|-------------|
/// | `_betxn_pre_{modify,add,modrdn,delete}` | Backend-transaction pre-operation |
/// | `_pre_{bind,add,modify,modrdn,delete}` | External pre-operation |
/// | `_internal_pre_{add,modify}` | Internal pre-operation (via sub-plugin) |
/// | `_be_pre_{add,modify,modrdn,delete}` | Backend pre-operation |
/// | `_post_{bind,add,modify,modrdn,delete}` | External post-operation (via sub-plugin) |
/// | `_internal_post_{add,modify,modrdn,delete}` | Internal post-operation |
/// | `_be_post_{add,modify,modrdn,delete}` | Backend post-operation |
/// | `_betxn_post_{add,modify,modrdn,delete}` | Backend-transaction post-operation |
/// | `_extop` | Extended operation (returns `i32` directly; supports `SLAPI_PLUGIN_EXTENDED_SENT_RESULT = -1`) |
///
/// ## Sub-plugin registration
///
/// DS does not allow `internalpreoperation` or `postoperation` hook slots to
/// be set directly on a `preoperation` plugin's init pblock.  The macro detects
/// when any such hooks are enabled and automatically calls
/// [`register_plugin_ext_group`](crate::plugin::register_plugin_ext_group) to
/// create linked child sub-plugins, passing the parent's identity so the child
/// inherits enable/disable state.
///
/// ## Plugin identity in start/close/task contexts
///
/// DS does **not** set `SLAPI_PLUGIN_IDENTITY` on the pblock passed to the
/// `start()` and `close()` lifecycle functions, nor on task handler pblocks.
/// Always use `plugin_id()` (which reads `<prefix>_PLUGINID`) for internal
/// LDAP operations in those contexts; never call `pb.get_plugin_identity()`
/// there as it returns `NULL`.
///
/// ## Task handler thread
///
/// The generated `<prefix>_plugin_task_handler` trampoline:
/// 1. Calls `task_validate(&e_before)` — return `Err(retcode)` to abort with that code.
/// 2. Spawns a `std::thread`; the task data and [`Task`](crate::task::Task) move into the thread.
/// 3. Optionally opens a [`BackendRefTxn`](crate::backend::BackendRefTxn) if
///    `task_be_dn_hint` returns `Some`.
/// 4. Calls `task_handler(&mut task, task_data)`:
///    - `Ok(_)` → commits the txn and calls `task.success()`.
///    - `Err(e)` → calls `task.error(e as i32)`; txn aborts on [`BackendRefTxn`](crate::backend::BackendRefTxn) drop.
/// 5. Sets `LDAP_SUCCESS` in `raw_returncode` and returns `DseCallbackStatus::Ok`.
///
/// ## Password storage
///
/// - `<prefix>_plugin_pwd_storage_encrypt_fn`: converts the return value of
///   `pwd_storage_encrypt` to a `libc::strdup`'d pointer; DS owns and frees it.
/// - `<prefix>_plugin_pwd_storage_compare_fn`: returns `0` (passwords match) or
///   `1` (no match or error).
///
/// [`SlapiPlugin3`]: crate::plugin::SlapiPlugin3
#[macro_export]
macro_rules! slapi_r_plugin_hooks {
    ($mod_ident:ident, $hooks_ident:ident) => (
        pastey::paste! {
            use libc;
            use std::ffi::{CString, CStr};

            static mut [<$mod_ident _PLUGINID>]: *const libc::c_void = std::ptr::null();

            pub(crate) fn plugin_id() -> PluginIdRef {
                PluginIdRef {
                    raw_pid: unsafe { [<$mod_ident _PLUGINID>] }
                }
            }

            #[no_mangle]
            pub extern "C" fn [<$mod_ident _plugin_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                log_error!(ErrorLevel::Trace, "it's alive!\n");

                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };

                // Setup the plugin id.
                unsafe {
                    [<$mod_ident _PLUGINID>] = pb.get_plugin_identity();
                }

                // One-time plugin initialisation (e.g. read SLAPI_PLUGIN_CONFIG_ENTRY).
                if let Err(e) = $hooks_ident::plugin_init(&mut pb) {
                    log_error!(ErrorLevel::Error, "plugin_init failed -> {:?}", e);
                    return 1;
                }

                // ── betxn pre-operation hooks ──────────────────────────────────────────
                // Cannot be set directly on an "object" plugin pblock — register a
                // separate "betxnpreoperation" sub-plugin via slapi_register_plugin_ext.

                if $hooks_ident::has_betxn_pre_add()
                    || $hooks_ident::has_betxn_pre_modify()
                    || $hooks_ident::has_betxn_pre_modrdn()
                    || $hooks_ident::has_betxn_pre_delete()
                {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::BeTxnPreOperation,
                        concat!(stringify!($mod_ident), " betxnpreoperation"),
                        concat!(stringify!($mod_ident), "_plugin_betxnpreoperation_init"),
                        [<$mod_ident _plugin_betxnpreoperation_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── pre-operation hooks ────────────────────────────────────────────────
                // Cannot be set directly on an "object" plugin pblock — register a
                // separate "preoperation" sub-plugin via slapi_register_plugin_ext.

                if $hooks_ident::has_pre_search()
                    || $hooks_ident::has_pre_compare()
                    || $hooks_ident::has_pre_bind()
                    || $hooks_ident::has_pre_add()
                    || $hooks_ident::has_pre_modify()
                    || $hooks_ident::has_pre_modrdn()
                    || $hooks_ident::has_pre_delete()
                {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::PreOperation,
                        concat!(stringify!($mod_ident), " preoperation"),
                        concat!(stringify!($mod_ident), "_plugin_preoperation_init"),
                        [<$mod_ident _plugin_preoperation_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── pre-extended-operation hook ────────────────────────────────────────
                // SLAPI_PLUGIN_PRE_EXTOP_FN (slot 413) requires plg_type ==
                // SLAPI_PLUGIN_PREEXTOPERATION, not SLAPI_PLUGIN_PREOPERATION.
                // Register as a separate "preextendedop" sub-plugin.

                if $hooks_ident::has_pre_extop() {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::PreExtendedOp,
                        concat!(stringify!($mod_ident), " preextendedop"),
                        concat!(stringify!($mod_ident), "_plugin_preextendedop_init"),
                        [<$mod_ident _plugin_preextendedop_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── internal pre-operation hooks ───────────────────────────────────────
                // Cannot be registered directly — register a separate
                // "internalpreoperation" sub-plugin via slapi_register_plugin_ext.

                if $hooks_ident::has_internal_pre_add() || $hooks_ident::has_internal_pre_modify() {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::InternalPreOperation,
                        concat!(stringify!($mod_ident), " internal preoperation"),
                        concat!(stringify!($mod_ident), "_plugin_internal_preop_init"),
                        [<$mod_ident _plugin_internal_preop_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── backend pre-operation hooks ────────────────────────────────────────
                // Cannot be set directly on an "object" plugin pblock — register a
                // separate "bepreoperation" sub-plugin via slapi_register_plugin_ext.

                if $hooks_ident::has_be_pre_add()
                    || $hooks_ident::has_be_pre_modify()
                    || $hooks_ident::has_be_pre_modrdn()
                    || $hooks_ident::has_be_pre_delete()
                {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::BePreOperation,
                        concat!(stringify!($mod_ident), " bepreoperation"),
                        concat!(stringify!($mod_ident), "_plugin_bepreoperation_init"),
                        [<$mod_ident _plugin_bepreoperation_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── post-operation hooks ───────────────────────────────────────────────
                // Post hooks also cannot be registered directly in a preoperation plugin's
                // init pblock.  Register a separate "postoperation" sub-plugin instead.

                if $hooks_ident::has_post_bind()
                    || $hooks_ident::has_post_add()
                    || $hooks_ident::has_post_modify()
                    || $hooks_ident::has_post_modrdn()
                    || $hooks_ident::has_post_delete()
                {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::PostOperation,
                        concat!(stringify!($mod_ident), " postoperation"),
                        concat!(stringify!($mod_ident), "_plugin_postop_init"),
                        [<$mod_ident _plugin_postop_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── internal post-operation hooks ──────────────────────────────────────

                // ── internal post-operation hooks ──────────────────────────────────────
                // Cannot be set directly on an "object" plugin pblock — register a
                // separate "internalpostoperation" sub-plugin.

                if $hooks_ident::has_internal_post_add()
                    || $hooks_ident::has_internal_post_modify()
                    || $hooks_ident::has_internal_post_modrdn()
                    || $hooks_ident::has_internal_post_delete()
                {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::InternalPostOperation,
                        concat!(stringify!($mod_ident), " internalpostoperation"),
                        concat!(stringify!($mod_ident), "_plugin_internalpostoperation_init"),
                        [<$mod_ident _plugin_internalpostoperation_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── backend post-operation hooks ───────────────────────────────────────
                // Cannot be set directly on an "object" plugin pblock — register a
                // separate "bepostoperation" sub-plugin via slapi_register_plugin_ext.

                if $hooks_ident::has_be_post_add()
                    || $hooks_ident::has_be_post_modify()
                    || $hooks_ident::has_be_post_modrdn()
                    || $hooks_ident::has_be_post_delete()
                {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::BePostOperation,
                        concat!(stringify!($mod_ident), " bepostoperation"),
                        concat!(stringify!($mod_ident), "_plugin_bepostoperation_init"),
                        [<$mod_ident _plugin_bepostoperation_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── backend-txn post-operation hooks ───────────────────────────────────
                // Cannot be set directly on an "object" plugin pblock — register a
                // separate "betxnpostoperation" sub-plugin via slapi_register_plugin_ext.

                if $hooks_ident::has_betxn_post_add()
                    || $hooks_ident::has_betxn_post_modify()
                    || $hooks_ident::has_betxn_post_modrdn()
                    || $hooks_ident::has_betxn_post_delete()
                {
                    let group_id = unsafe { [<$mod_ident _PLUGINID>] };
                    match unsafe { register_plugin_ext_group(
                        PluginType::BeTxnPostOperation,
                        concat!(stringify!($mod_ident), " betxnpostoperation"),
                        concat!(stringify!($mod_ident), "_plugin_betxnpostoperation_init"),
                        [<$mod_ident _plugin_betxnpostoperation_init>],
                        group_id,
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                // ── extended operation handler ─────────────────────────────────────────
                // For extendedop-type plugins the OID list is registered in plugin_init().
                // Here we only register the handler function pointer.

                if $hooks_ident::has_extop() {
                    match pb.register_extop_fn([<$mod_ident _plugin_extop>]) {
                        0 => {},
                        e => return e,
                    };
                }

                if $hooks_ident::has_pwd_storage() {
                    // SLAPI_PLUGIN_DESCRIPTION pbkdf2_sha256_pdesc
                    match pb.register_pwd_storage_encrypt_fn([<$mod_ident _plugin_pwd_storage_encrypt_fn>]) {
                        0 => {},
                        e => return e,
                    };
                    match pb.register_pwd_storage_compare_fn([<$mod_ident _plugin_pwd_storage_compare_fn>]) {
                        0 => {},
                        e => return e,
                    };
                    let scheme_name = CString::new($hooks_ident::pwd_scheme_name()).expect("invalid password scheme name");
                    // DS strdups this for us, so it owns it now.
                    match pb.register_pwd_storage_scheme_name(scheme_name.as_ptr()) {
                        0 => {},
                        e => return e,
                    };

                }

                // set the start fn
                match pb.register_start_fn([<$mod_ident _plugin_start>]) {
                    0 => {},
                    e => return e,
                };

                // set the close fn
                match pb.register_close_fn([<$mod_ident _plugin_close>]) {
                    0 => {},
                    e => return e,
                };

                0
            }

            pub extern "C" fn [<$mod_ident _plugin_start>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);

                if let Some(task_ident) = $hooks_ident::has_task_handler() {
                    match task_register_handler_fn(task_ident, [<$mod_ident _plugin_task_handler>], &mut pb) {
                        0 => {},
                        e => return e,
                    };
                };

                match $hooks_ident::start(&mut pb) {
                    Ok(()) => {
                        0
                    }
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "-> {:?}", e);
                        1
                    }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_close>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);

                if let Some(task_ident) = $hooks_ident::has_task_handler() {
                    match task_unregister_handler_fn(task_ident, [<$mod_ident _plugin_task_handler>]) {
                        0 => {},
                        e => return e,
                    };
                };

                match $hooks_ident::close(&mut pb) {
                    Ok(()) => {
                        0
                    }
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "-> {:?}", e);
                        1
                    }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_betxn_pre_modify>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::betxn_pre_modify(&mut pb) {
                    Ok(()) => {
                        0
                    }
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "-> {:?}", e);
                        1
                    }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_betxn_pre_add>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::betxn_pre_add(&mut pb) {
                    Ok(()) => {
                        0
                    }
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "-> {:?}", e);
                        1
                    }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_betxn_pre_modrdn>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::betxn_pre_modrdn(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_betxn_pre_delete>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::betxn_pre_delete(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            // ── extended operation trampoline ──────────────────────────────────────

            pub extern "C" fn [<$mod_ident _plugin_extop>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                $hooks_ident::extop(&mut pb)
            }

            // ── pre-operation trampolines ──────────────────────────────────────────

            pub extern "C" fn [<$mod_ident _plugin_pre_search>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::pre_search(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_pre_compare>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::pre_compare(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_pre_extop>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::pre_extop(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_pre_bind>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::pre_bind(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_pre_add>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::pre_add(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_pre_modify>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::pre_modify(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_pre_modrdn>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::pre_modrdn(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_pre_delete>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::pre_delete(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            // ── internal pre-operation sub-plugin init ─────────────────────────────
            // Called by SLAPI when it initialises the "internalpreoperation" sub-plugin
            // that was registered from the main plugin's _plugin_init via
            // register_plugin_ext_group.

            pub extern "C" fn [<$mod_ident _plugin_internal_preop_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_internal_pre_add() {
                    match pb.register_internal_pre_add_fn([<$mod_ident _plugin_internal_pre_add>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_internal_pre_modify() {
                    match pb.register_internal_pre_modify_fn([<$mod_ident _plugin_internal_pre_modify>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            // ── post-operation sub-plugin init ─────────────────────────────────────
            // Called by SLAPI when it initialises the "postoperation" sub-plugin that
            // was registered from the main plugin's _plugin_init via
            // register_plugin_ext_group.

            pub extern "C" fn [<$mod_ident _plugin_postop_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_post_bind() {
                    match pb.register_post_bind_fn([<$mod_ident _plugin_post_bind>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_post_add() {
                    match pb.register_post_add_fn([<$mod_ident _plugin_post_add>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_post_modify() {
                    match pb.register_post_modify_fn([<$mod_ident _plugin_post_modify>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_post_modrdn() {
                    match pb.register_post_modrdn_fn([<$mod_ident _plugin_post_modrdn>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_post_delete() {
                    match pb.register_post_delete_fn([<$mod_ident _plugin_post_delete>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            // ── internal pre-operation trampolines ─────────────────────────────────

            pub extern "C" fn [<$mod_ident _plugin_internal_pre_add>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::internal_pre_add(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_internal_pre_modify>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::internal_pre_modify(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            // ── backend pre-operation trampolines ──────────────────────────────────

            pub extern "C" fn [<$mod_ident _plugin_be_pre_add>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::be_pre_add(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_be_pre_modify>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::be_pre_modify(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_be_pre_modrdn>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::be_pre_modrdn(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_be_pre_delete>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::be_pre_delete(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            // ── post-operation trampolines ─────────────────────────────────────────

            pub extern "C" fn [<$mod_ident _plugin_post_bind>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::post_bind(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_post_add>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::post_add(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_post_modify>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::post_modify(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_post_modrdn>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::post_modrdn(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_post_delete>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::post_delete(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            // ── preoperation sub-plugin init ───────────────────────────────────────
            // An "object" plugin cannot set pre-operation function pointer slots
            // directly on its own pblock.  The main init calls
            // register_plugin_ext_group(PreOperation, …) which invokes this function
            // to set the hooks on a freshly-created preoperation sub-plugin pblock.

            pub extern "C" fn [<$mod_ident _plugin_preoperation_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_pre_search() {
                    match pb.register_pre_search_fn([<$mod_ident _plugin_pre_search>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_pre_compare() {
                    match pb.register_pre_compare_fn([<$mod_ident _plugin_pre_compare>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_pre_bind() {
                    match pb.register_pre_bind_fn([<$mod_ident _plugin_pre_bind>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_pre_add() {
                    match pb.register_pre_add_fn([<$mod_ident _plugin_pre_add>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_pre_modify() {
                    match pb.register_pre_modify_fn([<$mod_ident _plugin_pre_modify>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_pre_modrdn() {
                    match pb.register_pre_modrdn_fn([<$mod_ident _plugin_pre_modrdn>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_pre_delete() {
                    match pb.register_pre_delete_fn([<$mod_ident _plugin_pre_delete>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            // ── pre-extended-operation sub-plugin init ─────────────────────────────
            // SLAPI_PLUGIN_PRE_EXTOP_FN (slot 413) requires plg_type ==
            // SLAPI_PLUGIN_PREEXTOPERATION — it cannot be set on a "preoperation"
            // pblock.  The main init calls register_plugin_ext_group(PreExtendedOp, …)
            // which invokes this function on a fresh "preextendedop" pblock.

            pub extern "C" fn [<$mod_ident _plugin_preextendedop_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_pre_extop() {
                    match pb.register_pre_extop_fn([<$mod_ident _plugin_pre_extop>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            // ── backend pre-operation sub-plugin init ──────────────────────────────
            // Used when the main plugin is *not* a bepreoperation plugin itself but
            // needs BE_PRE_* hooks — e.g. a preoperation plugin that calls
            // register_plugin_ext_group(BePreOperation, …) from plugin_init.

            pub extern "C" fn [<$mod_ident _plugin_bepreoperation_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_be_pre_add() {
                    match pb.register_be_pre_add_fn([<$mod_ident _plugin_be_pre_add>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_be_pre_modify() {
                    match pb.register_be_pre_modify_fn([<$mod_ident _plugin_be_pre_modify>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_be_pre_modrdn() {
                    match pb.register_be_pre_modrdn_fn([<$mod_ident _plugin_be_pre_modrdn>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_be_pre_delete() {
                    match pb.register_be_pre_delete_fn([<$mod_ident _plugin_be_pre_delete>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            // ── backend post-operation sub-plugin init ─────────────────────────────
            // Used when the main plugin is *not* a bepostoperation plugin itself but
            // needs BE_POST_* hooks — e.g. a preoperation plugin that calls
            // register_plugin_ext_group(BePostOperation, …) from plugin_init.

            pub extern "C" fn [<$mod_ident _plugin_bepostoperation_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_be_post_add() {
                    match pb.register_be_post_add_fn([<$mod_ident _plugin_be_post_add>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_be_post_modify() {
                    match pb.register_be_post_modify_fn([<$mod_ident _plugin_be_post_modify>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_be_post_modrdn() {
                    match pb.register_be_post_modrdn_fn([<$mod_ident _plugin_be_post_modrdn>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_be_post_delete() {
                    match pb.register_be_post_delete_fn([<$mod_ident _plugin_be_post_delete>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            // ── backend-txn pre-operation sub-plugin init ──────────────────────────
            // Used when the main plugin is *not* a betxnpreoperation plugin itself but
            // needs BETXN_PRE_* hooks — e.g. a preoperation plugin that calls
            // register_plugin_ext_group(BeTxnPreOperation, …) from plugin_init.

            pub extern "C" fn [<$mod_ident _plugin_betxnpreoperation_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_betxn_pre_add() {
                    match pb.register_betxn_pre_add_fn([<$mod_ident _plugin_betxn_pre_add>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_betxn_pre_modify() {
                    match pb.register_betxn_pre_modify_fn([<$mod_ident _plugin_betxn_pre_modify>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_betxn_pre_modrdn() {
                    match pb.register_betxn_pre_modrdn_fn([<$mod_ident _plugin_betxn_pre_modrdn>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_betxn_pre_delete() {
                    match pb.register_betxn_pre_delete_fn([<$mod_ident _plugin_betxn_pre_delete>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            // ── internal post-operation trampolines ────────────────────────────────

            pub extern "C" fn [<$mod_ident _plugin_internal_post_add>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::internal_post_add(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_internal_post_modify>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::internal_post_modify(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_internal_post_modrdn>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::internal_post_modrdn(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_internal_post_delete>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::internal_post_delete(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            // ── backend post-operation trampolines ─────────────────────────────────

            pub extern "C" fn [<$mod_ident _plugin_be_post_add>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::be_post_add(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_be_post_modify>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::be_post_modify(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_be_post_modrdn>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::be_post_modrdn(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_be_post_delete>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::be_post_delete(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            // ── backend-txn post-operation trampolines ─────────────────────────────

            pub extern "C" fn [<$mod_ident _plugin_betxn_post_add>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::betxn_post_add(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_betxn_post_modify>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::betxn_post_modify(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_betxn_post_modrdn>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::betxn_post_modrdn(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_betxn_post_delete>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match $hooks_ident::betxn_post_delete(&mut pb) {
                    Ok(()) => 0,
                    Err(e) => { log_error!(ErrorLevel::Error, "-> {:?}", e); 1 }
                }
            }

            // ── betxn post-operation sub-plugin init ───────────────────────────────
            // An "object" plugin cannot set betxn post-operation function pointer slots
            // directly.  The main init calls register_plugin_ext_group(BeTxnPostOperation, …)
            // which invokes this function on a fresh betxnpostoperation pblock.

            pub extern "C" fn [<$mod_ident _plugin_betxnpostoperation_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_betxn_post_add() {
                    match pb.register_betxn_post_add_fn([<$mod_ident _plugin_betxn_post_add>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_betxn_post_modify() {
                    match pb.register_betxn_post_modify_fn([<$mod_ident _plugin_betxn_post_modify>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_betxn_post_modrdn() {
                    match pb.register_betxn_post_modrdn_fn([<$mod_ident _plugin_betxn_post_modrdn>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_betxn_post_delete() {
                    match pb.register_betxn_post_delete_fn([<$mod_ident _plugin_betxn_post_delete>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            // ── internal post-operation sub-plugin init ────────────────────────────
            // An "object" plugin cannot set internal post-operation slots directly.
            // The main init calls register_plugin_ext_group(InternalPostOperation, …)
            // which invokes this function on a fresh internalpostoperation pblock.

            pub extern "C" fn [<$mod_ident _plugin_internalpostoperation_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                match pb.set_plugin_version(&PluginVersion::V03) {
                    0 => {},
                    e => return e,
                };
                if $hooks_ident::has_internal_post_add() {
                    match pb.register_internal_post_add_fn([<$mod_ident _plugin_internal_post_add>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_internal_post_modify() {
                    match pb.register_internal_post_modify_fn([<$mod_ident _plugin_internal_post_modify>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_internal_post_modrdn() {
                    match pb.register_internal_post_modrdn_fn([<$mod_ident _plugin_internal_post_modrdn>]) {
                        0 => {},
                        e => return e,
                    };
                }
                if $hooks_ident::has_internal_post_delete() {
                    match pb.register_internal_post_delete_fn([<$mod_ident _plugin_internal_post_delete>]) {
                        0 => {},
                        e => return e,
                    };
                }
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_task_handler>](
                raw_pb: *const libc::c_void,
                raw_e_before: *const libc::c_void,
                _raw_e_after: *const libc::c_void,
                raw_returncode: *mut i32,
                _raw_returntext: *mut c_char,
                raw_arg: *const libc::c_void,
            ) -> i32 {
                let mut pb = PblockRef::new(raw_pb);

                let e_before = EntryRef::new(raw_e_before);
                // let e_after = EntryRef::new(raw_e_after);

                let task_data = match $hooks_ident::task_validate(
                    &e_before
                ) {
                    Ok(data) => data,
                    Err(retcode) => {
                        unsafe { *raw_returncode = retcode as i32 };
                        return DseCallbackStatus::Error as i32
                    }
                };

                let mut task = Task::new(&e_before, raw_arg);
                task.register_destructor_fn([<$mod_ident _plugin_task_destructor>]);

                // Setup the task thread and then run it. Remember, because Rust is
                // smarter about memory, the move statement here moves the task wrapper and
                // task_data to the thread, so they drop on thread close. No need for a
                // destructor beyond blocking on the thread to complete.
                std::thread::spawn(move || {
                    log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_task_thread => begin"));
                    // Indicate the task is begun
                    task.begin();
                    // Start a txn
                    let be: Option<BackendRef> = match $hooks_ident::task_be_dn_hint(&task_data)
                        .map(|be_dn| {
                            BackendRef::new(&be_dn)
                        })
                        .transpose() {
                            Ok(v) => v,
                            Err(e) => {
                                log_error!(ErrorLevel::Error, concat!(stringify!($mod_ident), "_plugin_task_thread => task error -> selected dn does not exist: {:?}"), e);
                                task.error(PluginError::TxnFailure as i32);
                                return;
                            }
                        };
                    let be_txn: Option<BackendRefTxn> = match be {
                        Some(b) => {
                            match b.begin_txn() {
                                Ok(txn) => Some(txn),
                                Err(e) => {
                                    log_error!(ErrorLevel::Error, concat!(stringify!($mod_ident), "_plugin_task_thread => task error -> unable to begin txn: {:?}"), e);
                                    task.error(PluginError::TxnFailure as i32);
                                    return;
                                }
                            }
                        }
                        None => None,
                    };

                    // Abort or commit the txn here.
                    match $hooks_ident::task_handler(&mut task, task_data) {
                        Ok(_data) => {
                            if let Some(be_txn) = be_txn {
                                if let Err(e) = be_txn.commit() {
                                    log_error!(ErrorLevel::Error,
                                        "{}_plugin_task_thread => commit failed: {:?}",
                                        stringify!($mod_ident), e);
                                }
                            }
                            // These will set the status, and guarantee the drop
                            task.success();
                        }
                        Err(e) => {
                            log_error!(ErrorLevel::Error, "{}_plugin_task_thread => task error -> {:?}", stringify!($mod_ident), e);
                            // These will set the status, and guarantee the drop
                            task.error(e as i32);
                            // On drop, be_txn implicitly aborts.
                        }
                    };

                    log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_task_thread <= complete"));
                });

                // Indicate that the thread started just fine.
                unsafe { *raw_returncode = LDAP_SUCCESS };
                DseCallbackStatus::Ok as i32
            }

            pub extern "C" fn [<$mod_ident _plugin_task_destructor>](
                raw_task: *const libc::c_void,
            ) {
                // Simply block until the task refcount drops to 0.
                let task = TaskRef::new(raw_task);
                task.block();
            }

            pub extern "C" fn [<$mod_ident _plugin_pwd_storage_encrypt_fn>](
                cleartext: *const c_char,
            ) -> *const c_char {
                let cleartext = unsafe { CStr::from_ptr(cleartext) };
                let clear_str = match cleartext.to_str() {
                    Ok(s) => s,
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "{}_plugin_pwd_storage_encrypt_fn => error -> {:?}", stringify!($mod_ident), e);
                        return std::ptr::null();
                    }
                };
                match $hooks_ident::pwd_storage_encrypt(clear_str)
                    // do some conversions.
                    .and_then(|s| {
                        // DS needs to own the returned value, so we have to alloc it for ds.
                        CString::new(s)
                            .map_err(|e| {
                                PluginError::GenericFailure
                            })
                            .map(|cs| {
                                unsafe { libc::strdup(cs.as_ptr()) }
                            })
                    })
                {
                    Ok(s_ptr) => {
                        s_ptr
                    }
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "{}_plugin_pwd_storage_encrypt_fn => error -> {:?}", stringify!($mod_ident), e);
                        std::ptr::null()
                    }
                }
            }

            pub extern "C" fn [<$mod_ident _plugin_pwd_storage_compare_fn>](
                cleartext: *const c_char,
                encrypted: *const c_char,
            ) -> i32 {
                // 1 is failure, 0 success.
                let cleartext = unsafe { CStr::from_ptr(cleartext) };
                let clear_str = match cleartext.to_str() {
                    Ok(s) => s,
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "{}_plugin_pwd_storage_compare_fn => error -> {:?}", stringify!($mod_ident), e);
                        return 1;
                    }
                };

                let encrypted = unsafe { CStr::from_ptr(encrypted) };
                let enc_str = match encrypted.to_str() {
                    Ok(s) => s,
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "{}_plugin_pwd_storage_compare_fn => error -> {:?}", stringify!($mod_ident), e);
                        return 1;
                    }
                };

                match $hooks_ident::pwd_storage_compare(clear_str, enc_str) {
                    Ok(r) => {
                        if r {
                            0
                        } else {
                            1
                        }
                    }
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "{}_plugin_pwd_storage_compare_fn => error -> {:?}", stringify!($mod_ident), e);
                        1
                    }
                }
            }

        } // end paste::paste!
    )
} // end macro

/// Generate DS entry-point symbols for an attribute-syntax and matching-rule plugin.
///
/// Invoke once in the plugin crate's `lib.rs` after importing the prelude:
///
/// ```rust,ignore
/// use slapi_r_plugin::prelude::*;
///
/// slapi_r_syntax_plugin_hooks!(ipa_utf8, IpaUtf8Syntax);
/// ```
///
/// # Parameters
/// - `$mod_ident` — identifier prefix for all generated symbols.
/// - `$hooks_ident` — type that implements [`SlapiSyntaxPlugin1`], and
///   optionally [`SlapiOrdMr`] and/or [`SlapiSubMr`].
///
/// # Generated symbols
///
/// Where `<prefix>` = `$mod_ident`:
///
/// | Symbol | Description |
/// |--------|-------------|
/// | `#[no_mangle] pub extern "C" fn <prefix>_plugin_init` | Primary DS entry point |
/// | `pub extern "C" fn <prefix>_plugin_syntax_validate` | Validates a single BER value |
/// | `pub extern "C" fn <prefix>_plugin_mr_filter_ava` | Shared EQ / ORD filter-test trampoline |
/// | `#[no_mangle] pub extern "C" fn <prefix>_plugin_eq_mr_init` | Equality MR sub-plugin init |
/// | EQ MR stubs | `filter_create`, `indexer_create`, `filter_sub`, `assertion2keys_ava/sub`, `names`, `compare` (all return 0) |
/// | `pub extern "C" fn <prefix>_plugin_eq_mr_filter_values2keys` | Converts values to index keys |
/// | SUB MR stubs | All return 0 (not yet implemented) |
/// | `#[no_mangle] pub extern "C" fn <prefix>_plugin_ord_mr_init` | Ordering / substring MR sub-plugin init (when `ord_mr_oid()` or `sub_mr_oid()` is `Some`) |
/// | ORD MR trampolines | `filter_create`, `indexer_create`, `filter_sub`, `values2keys`, `assertion2keys_ava/sub`, `names` (stubs) |
/// | `pub extern "C" fn <prefix>_plugin_ord_mr_filter_compare` | Calls `filter_compare`; maps `Ordering` to −1/0/1 |
///
/// ## Filter AVA result convention
///
/// DS expects `0` to mean "entry matches" and non-zero to mean "no match".
/// Rust `bool` maps `true → 1` and `false → 0`, which is the **opposite**.
/// The shared `<prefix>_plugin_mr_filter_ava` trampoline therefore flips the
/// result with `(!b) as i32` before returning it to DS.
///
/// ## Filter type dispatch
///
/// `<prefix>_plugin_mr_filter_ava` receives a raw `i_ftype` integer, converts
/// it to a [`FilterType`](crate::constants::FilterType) via `TryFrom<i32>`,
/// then dispatches:
///
/// - [`FilterType::Equality`](crate::constants::FilterType::Equality) →
///   `SlapiSyntaxPlugin1::filter_ava_eq`
/// - [`FilterType::Ge`](crate::constants::FilterType::Ge) /
///   [`FilterType::Le`](crate::constants::FilterType::Le) →
///   `SlapiOrdMr::filter_ava_ord` (maps `Ordering::Greater|Equal → true` for
///   `>=`; `Ordering::Less|Equal → true` for `<=`)
/// - All other types → `Err(PluginError::Unimplemented)`
///
/// ## Values-to-keys conversion
///
/// `<prefix>_plugin_eq_mr_filter_values2keys` calls
/// `SlapiSyntaxPlugin1::eq_mr_filter_values2keys` and transfers ownership of
/// the resulting [`ValueArray`](crate::value::ValueArray) to DS by calling
/// `ValueArray::take_ownership()` and writing the raw pointer into the
/// `raw_ivals` output parameter.
///
/// [`SlapiSyntaxPlugin1`]: crate::syntax_plugin::SlapiSyntaxPlugin1
/// [`SlapiOrdMr`]: crate::syntax_plugin::SlapiOrdMr
/// [`SlapiSubMr`]: crate::syntax_plugin::SlapiSubMr
#[macro_export]
macro_rules! slapi_r_syntax_plugin_hooks {
    (
        $mod_ident:ident,
        $hooks_ident:ident
    ) => (
        pastey::paste! {
            use libc;
            use std::convert::TryFrom;
            use std::ffi::CString;

            #[no_mangle]
            pub extern "C" fn [<$mod_ident _plugin_init>](raw_pb: *const libc::c_void) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                log_error!(ErrorLevel::Trace, "slapi_r_syntax_plugin_hooks => begin");
                // Setup our plugin
                match pb.set_plugin_version(&PluginVersion::V01) {
                    0 => {},
                    e => return e,
                };

                // Setup the names/oids that this plugin provides syntaxes for.
                // DS will clone these, so they can be ephemeral to this function.
                let name_vec = Charray::new($hooks_ident::attr_supported_names().as_slice()).expect("invalid supported names");
                match pb.register_syntax_names(name_vec.as_ptr()) {
                    0 => {},
                    e => return e,
                };

                let attr_oid = CString::new($hooks_ident::attr_oid()).expect("invalid attr oid");
                match pb.register_syntax_oid(attr_oid.as_ptr()) {
                    0 => {},
                    e => return e,
                };

                match pb.register_syntax_validate_fn([<$mod_ident _plugin_syntax_validate>]) {
                    0 => {},
                    e => return e,
                };

                // Now setup the MR's
                match unsafe { register_plugin_ext(
                    PluginType::MatchingRule,
                    $hooks_ident::eq_mr_name(),
                    concat!(stringify!($mod_ident), "_plugin_eq_mr_init"),
                    [<$mod_ident _plugin_eq_mr_init>]
                ) } {
                    0 => {},
                    e => return e,
                };

                if $hooks_ident::sub_mr_oid().is_some() {
                    match unsafe { register_plugin_ext(
                        PluginType::MatchingRule,
                        $hooks_ident::sub_mr_name(),
                        concat!(stringify!($mod_ident), "_plugin_ord_mr_init"),
                        [<$mod_ident _plugin_ord_mr_init>]
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                if $hooks_ident::ord_mr_oid().is_some() {
                    match unsafe { register_plugin_ext(
                        PluginType::MatchingRule,
                        $hooks_ident::ord_mr_name(),
                        concat!(stringify!($mod_ident), "_plugin_ord_mr_init"),
                        [<$mod_ident _plugin_ord_mr_init>]
                    ) } {
                        0 => {},
                        e => return e,
                    };
                }

                log_error!(ErrorLevel::Trace, "slapi_r_syntax_plugin_hooks <= success");

                0
            }

            pub extern "C" fn [<$mod_ident _plugin_syntax_validate>](
                raw_berval: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_syntax_validate => begin"));

                let bval = BerValRef::new(raw_berval);

                match $hooks_ident::syntax_validate(&bval) {
                    Ok(()) => {
                        log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_syntax_validate <= success"));
                        LDAP_SUCCESS
                    }
                    Err(e) => {
                        log_error!(ErrorLevel::Warning,
                            "{}_plugin_syntax_validate error -> {:?}", stringify!($mod_ident), e
                        );
                        e as i32
                    }
                }
            }

            // All the MR types share this.
            pub extern "C" fn [<$mod_ident _plugin_mr_filter_ava>](
                raw_pb: *const libc::c_void,
                raw_bvfilter: *const libc::c_void,
                raw_bvals: *const libc::c_void,
                i_ftype: i32,
                _retval: *mut libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_mr_filter_ava => begin"));
                let mut pb = PblockRef::new(raw_pb);
                let bvfilter = BerValRef::new(raw_bvfilter);
                let bvals = ValueArrayRef::new(raw_bvals);
                let ftype = match FilterType::try_from(i_ftype) {
                    Ok(f) => f,
                    Err(e) => {
                        log_error!(ErrorLevel::Error, "{}_plugin_ord_mr_filter_ava Error -> {:?}",
                        stringify!($mod_ident), e);
                        return e as i32
                    }
                };

                let r: Result<bool, PluginError> = match ftype {
                    FilterType::And | FilterType::Or | FilterType::Not => {
                        Err(PluginError::InvalidFilter)
                    }
                    FilterType::Equality => {
                        $hooks_ident::filter_ava_eq(&mut pb, &bvfilter, &bvals)
                    }
                    FilterType::Substring => {
                        Err(PluginError::Unimplemented)
                    }
                    FilterType::Ge => {
                        $hooks_ident::filter_ava_ord(&mut pb, &bvfilter, &bvals)
                            .map(|o_ord| {
                                match o_ord {
                                    Some(Ordering::Greater) | Some(Ordering::Equal) => true,
                                    Some(Ordering::Less) | None => false,
                                }
                            })
                    }
                    FilterType::Le => {
                        $hooks_ident::filter_ava_ord(&mut pb, &bvfilter, &bvals)
                            .map(|o_ord| {
                                match o_ord {
                                    Some(Ordering::Less) | Some(Ordering::Equal) => true,
                                    Some(Ordering::Greater) | None => false,
                                }
                            })
                    }
                    FilterType::Present => {
                        Err(PluginError::Unimplemented)
                    }
                    FilterType::Approx => {
                        Err(PluginError::Unimplemented)
                    }
                    FilterType::Extended => {
                        Err(PluginError::Unimplemented)
                    }
                };

                match r {
                    Ok(b) => {
                        log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_mr_filter_ava <= success"));
                        // rust bool into i32 will become 0 false, 1 true. However, ds expects 0 true and 1 false for
                        // for the filter_ava match. So we flip the bool, and send it back.
                        (!b) as i32
                    }
                    Err(e) => {
                        log_error!(ErrorLevel::Warning,
                            "{}_plugin_mr_filter_ava error -> {:?}",
                            stringify!($mod_ident), e
                        );
                        e as i32
                    }
                }
            }


            // EQ MR plugin hooks
            #[no_mangle]
            pub extern "C" fn [<$mod_ident _plugin_eq_mr_init>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_init => begin"));
                match pb.set_plugin_version(&PluginVersion::V01) {
                    0 => {},
                    e => return e,
                };

                let name_vec = Charray::new($hooks_ident::eq_mr_supported_names().as_slice()).expect("invalid mr supported names");
                let name_ptr = name_vec.as_ptr();
                // SLAPI_PLUGIN_MR_NAMES
                match pb.register_mr_names(name_ptr) {
                    0 => {},
                    e => return e,
                };

                // description
                // SLAPI_PLUGIN_MR_FILTER_CREATE_FN
                match pb.register_mr_filter_create_fn([<$mod_ident _plugin_eq_mr_filter_create>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_INDEXER_CREATE_FN
                match pb.register_mr_indexer_create_fn([<$mod_ident _plugin_eq_mr_indexer_create>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_FILTER_AVA
                match pb.register_mr_filter_ava_fn([<$mod_ident _plugin_mr_filter_ava>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_FILTER_SUB
                match pb.register_mr_filter_sub_fn([<$mod_ident _plugin_eq_mr_filter_sub>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_VALUES2KEYS
                match pb.register_mr_values2keys_fn([<$mod_ident _plugin_eq_mr_filter_values2keys>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_ASSERTION2KEYS_AVA
                match pb.register_mr_assertion2keys_ava_fn([<$mod_ident _plugin_eq_mr_filter_assertion2keys_ava>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_ASSERTION2KEYS_SUB
                match pb.register_mr_assertion2keys_sub_fn([<$mod_ident _plugin_eq_mr_filter_assertion2keys_sub>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_COMPARE
                match pb.register_mr_compare_fn([<$mod_ident _plugin_eq_mr_filter_compare>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_NORMALIZE

                // Finaly, register the MR
                match unsafe { matchingrule_register($hooks_ident::eq_mr_oid(), $hooks_ident::eq_mr_name(), $hooks_ident::eq_mr_desc(), $hooks_ident::attr_oid(), &$hooks_ident::attr_compat_oids()) } {
                    0 => {},
                    e => return e,
                };

                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_init <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_eq_mr_filter_create>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_create => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_create <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_eq_mr_indexer_create>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_indexer_create => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_indexer_create <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_eq_mr_filter_sub>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_sub => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_sub <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_eq_mr_filter_values2keys>](
                raw_pb: *const libc::c_void,
                raw_vals: *const libc::c_void,
                raw_ivals: *mut libc::c_void,
                i_ftype: i32,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_values2keys => begin"));
                let mut pb = PblockRef::new(raw_pb);
                let vals = ValueArrayRef::new(raw_vals);
                let ftype = match FilterType::try_from(i_ftype) {
                    Ok(f) => f,
                    Err(e) => {
                        log_error!(ErrorLevel::Error,
                        "{}_plugin_eq_mr_filter_values2keys Error -> {:?}",
                        stringify!($mod_ident),
                        e);
                        return e as i32
                    }
                };

                if (ftype != FilterType::Equality && ftype != FilterType::Approx) {
                    log_error!(ErrorLevel::Error,
                        "{}_plugin_eq_mr_filter_values2keys Error -> Invalid Filter type",
                        stringify!($mod_ident),
                        );
                    return PluginError::InvalidFilter  as i32
                }

                let va = match $hooks_ident::eq_mr_filter_values2keys(&mut pb, &vals) {
                    Ok(va) => va,
                    Err(e) => {
                        log_error!(ErrorLevel::Error,
                        "{}_plugin_eq_mr_filter_values2keys Error -> {:?}",
                        stringify!($mod_ident),
                        e);
                        return e as i32
                    }
                };

                // Now, deconstruct the va, get the pointer, and put it into the ivals.
                unsafe {
                    let ivals_ptr: *mut *const libc::c_void = raw_ivals as *mut _;
                    (*ivals_ptr) = va.take_ownership() as *const libc::c_void;
                }

                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_values2keys <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_eq_mr_filter_assertion2keys_ava>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_assertion2keys_ava => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_assertion2keys_ava <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_eq_mr_filter_assertion2keys_sub>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_assertion2keys_sub => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_assertion2keys_sub <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_eq_mr_filter_names>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                // This is probably another char pointer.
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_eq_mr_filter_compare>](
                raw_va: *const libc::c_void,
                raw_vb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_compare => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_eq_mr_filter_compare <= success"));
                0
            }

            // SUB MR plugin hooks

            pub extern "C" fn [<$mod_ident _plugin_sub_mr_filter_create>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_create => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_create <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_sub_mr_indexer_create>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_indexer_create => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_indexer_create <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_sub_mr_filter_sub>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_sub => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_sub <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_sub_mr_filter_values2keys>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_values2keys => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_values2keys <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_sub_mr_filter_assertion2keys_ava>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_assertion2keys_ava => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_assertion2keys_ava <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_sub_mr_filter_assertion2keys_sub>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_assertion2keys_sub => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_assertion2keys_sub <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_sub_mr_filter_names>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                // Probably a char array
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_sub_mr_filter_compare>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_compare => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_sub_mr_filter_compare <= success"));
                0
            }

            // ORD MR plugin hooks
            #[no_mangle]
            pub extern "C" fn [<$mod_ident _plugin_ord_mr_init>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                let mut pb = PblockRef::new(raw_pb);
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_init => begin"));
                match pb.set_plugin_version(&PluginVersion::V01) {
                    0 => {},
                    e => return e,
                };

                let name_vec = Charray::new($hooks_ident::ord_mr_supported_names().as_slice()).expect("invalid ord supported names");
                let name_ptr = name_vec.as_ptr();
                // SLAPI_PLUGIN_MR_NAMES
                match pb.register_mr_names(name_ptr) {
                    0 => {},
                    e => return e,
                };

                // description
                // SLAPI_PLUGIN_MR_FILTER_CREATE_FN
                match pb.register_mr_filter_create_fn([<$mod_ident _plugin_ord_mr_filter_create>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_INDEXER_CREATE_FN
                match pb.register_mr_indexer_create_fn([<$mod_ident _plugin_ord_mr_indexer_create>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_FILTER_AVA
                match pb.register_mr_filter_ava_fn([<$mod_ident _plugin_mr_filter_ava>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_FILTER_SUB
                match pb.register_mr_filter_sub_fn([<$mod_ident _plugin_ord_mr_filter_sub>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_VALUES2KEYS
                /*
                match pb.register_mr_values2keys_fn([<$mod_ident _plugin_ord_mr_filter_values2keys>]) {
                    0 => {},
                    e => return e,
                };
                */
                // SLAPI_PLUGIN_MR_ASSERTION2KEYS_AVA
                match pb.register_mr_assertion2keys_ava_fn([<$mod_ident _plugin_ord_mr_filter_assertion2keys_ava>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_ASSERTION2KEYS_SUB
                match pb.register_mr_assertion2keys_sub_fn([<$mod_ident _plugin_ord_mr_filter_assertion2keys_sub>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_COMPARE
                match pb.register_mr_compare_fn([<$mod_ident _plugin_ord_mr_filter_compare>]) {
                    0 => {},
                    e => return e,
                };
                // SLAPI_PLUGIN_MR_NORMALIZE

                // Finaly, register the MR
                match unsafe { matchingrule_register($hooks_ident::ord_mr_oid().unwrap(), $hooks_ident::ord_mr_name(), $hooks_ident::ord_mr_desc(), $hooks_ident::attr_oid(), &$hooks_ident::attr_compat_oids()) } {
                    0 => {},
                    e => return e,
                };

                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_init <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_ord_mr_filter_create>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_create => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_create <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_ord_mr_indexer_create>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_indexer_create => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_indexer_create <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_ord_mr_filter_sub>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_sub => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_sub <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_ord_mr_filter_values2keys>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_values2keys => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_values2keys <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_ord_mr_filter_assertion2keys_ava>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_assertion2keys_ava => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_assertion2keys_ava <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_ord_mr_filter_assertion2keys_sub>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_assertion2keys_sub => begin"));
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_assertion2keys_sub <= success"));
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_ord_mr_filter_names>](
                raw_pb: *const libc::c_void,
            ) -> i32 {
                // probably char pointers
                0
            }

            pub extern "C" fn [<$mod_ident _plugin_ord_mr_filter_compare>](
                raw_va: *const libc::c_void,
                raw_vb: *const libc::c_void,
            ) -> i32 {
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_compare => begin"));
                let va = BerValRef::new(raw_va);
                let vb = BerValRef::new(raw_vb);
                let rc = match $hooks_ident::filter_compare(&va, &vb) {
                    Ordering::Less => -1,
                    Ordering::Equal => 0,
                    Ordering::Greater => 1,
                };
                log_error!(ErrorLevel::Trace, concat!(stringify!($mod_ident), "_plugin_ord_mr_filter_compare <= success"));
                rc
            }

        } // end paste::paste!
    )
} // end macro

/// Generate a named `extern "C"` search result callback for `Search::new_map_entry`.
///
/// DS calls the search-entry callback with signature
/// `fn(entry: *const c_void, callback_data: *const c_void) -> i32` — **entry
/// first, data second**.  This macro generates a correctly-ordered `extern "C"`
/// wrapper that casts the raw pointers and delegates to a safe Rust function.
///
/// # Parameters
/// - `$mod_ident` — module prefix (unused beyond grouping; included for
///   consistency with the other plugin macros).
/// - `$cb_target_ident` — name of the generated `extern "C"` function.
/// - `$cb_mod_ident` — the Rust function to call; must have the signature
///   `fn(&EntryRef, &T) -> Result<_, LDAPError>`.
///
/// # Generated symbol
///
/// ```text
/// #[no_mangle]
/// pub extern "C" fn $cb_target_ident(
///     raw_e: *const c_void,
///     raw_data: *const c_void,
/// ) -> i32
/// ```
///
/// The generated function:
/// - Wraps `raw_e` in an [`EntryRef`](crate::entry::EntryRef).
/// - Casts `raw_data` to `*const T` and dereferences it (the caller must ensure
///   it points to a valid `T`).
/// - Calls `$cb_mod_ident(&e, data)`.
/// - Returns `LDAPError::Success as i32` on `Ok(_)`, or `e as i32` on `Err(e)`.
///
/// # Example
///
/// ```rust,ignore
/// slapi_r_search_callback_mapfn!(ipa_uuid, config_entry_cb, config_entry_cb_inner);
/// ```
///
/// [`Search::new_map_entry`]: crate::search::Search::new_map_entry
#[macro_export]
macro_rules! slapi_r_search_callback_mapfn {
    (
        $mod_ident:ident,
        $cb_target_ident:ident,
        $cb_mod_ident:ident
    ) => {
        pastey::paste! {
            #[no_mangle]
            pub extern "C" fn [<$cb_target_ident>](
                raw_e: *const libc::c_void,
                raw_data: *const libc::c_void,
            ) -> i32 {
                let e = EntryRef::new(raw_e);
                let data_ptr = raw_data as *const _;
                let data = unsafe { &(*data_ptr) };
                match $cb_mod_ident(&e, data) {
                    Ok(_) => LDAPError::Success as i32,
                    Err(e) => e as i32,
                }
            }
        } // end paste::paste!
    };
} // end macro

/// Read a value from a `Mutex<Option<S>>` plugin-state global.
///
/// Locks the mutex, unwraps the `Option`, and evaluates the closure body
/// with a reference to the inner state.  Returns `None` when the mutex
/// holds `None` (plugin not started or in degraded mode).
///
/// # Example
///
/// ```rust,ignore
/// // Retrieve a single field from the plugin state without holding the
/// // lock across FFI calls:
/// let realm: Option<String> = with_plugin_state!(PLUGIN_STATE, |s| {
///     s.krb_config.as_ref().map(|k| k.realm.clone())
/// });
/// ```
///
/// The macro evaluates to `Option<T>` where `T` is the type produced by
/// the closure body.  The mutex guard is released before the macro yields,
/// so no lock is held after the expression completes.
#[macro_export]
macro_rules! with_plugin_state {
    ($state:expr, |$s:ident| $body:expr) => {{
        let __guard = $state.lock().unwrap();
        __guard.as_ref().and_then(|$s| $body)
    }};
}
