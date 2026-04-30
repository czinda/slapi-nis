// SPDX-License-Identifier: GPL-2.0-or-later
//! Schema Compatibility plugin entry point.
//!
//! Ported from `plug-sch.c`.  This module implements the 389 Directory Server
//! plugin that synthesizes a *virtual compat tree* — a read-only LDAP subtree
//! whose entries are derived on-the-fly from real source entries stored in the
//! same server.  The compat tree is held entirely in an in-memory cache
//! (see the [`map`] module) and is served from the [`backend::handle_pre_search`]
//! hook without touching any database backend.
//!
//! # Hook strategy
//!
//! Only `betxn_post_*` hooks update the cache.  Non-betxn `post_*` and
//! `internal_post_*` variants are intentionally disabled to avoid registering
//! a second `postoperation` sub-plugin in the SLAPI dispatch chain, which
//! would interact badly with other betxn-aware plugins such as `memberof`.
//!
//! # Startup and priming
//!
//! During [`SchemaCompatPlugin::start`] the cache is populated synchronously
//! for all configured sets.  When the database was empty at start time
//! (i.e. the `ldapadd` of source entries has not yet run), a background thread
//! waits [`SCAN_DELAY_SECS`] seconds and then re-primes the cache.
//!
//! # PAM authentication
//!
//! Bind requests targeting compat entries that were populated from NSSwitch
//! (rather than real LDAP source entries) are intercepted by the `pre_bind`
//! hook and forwarded to PAM via the [`pam`] module.  A successful PAM
//! authentication sets the connection DN and auth method directly on the
//! SLAPI connection, then sends an `LDAP_SUCCESS` result and returns
//! [`PluginError::GenericFailure`] to suppress further DS processing.
#![warn(clippy::pedantic)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

pub mod backend;
pub mod backend_shared;
pub mod format;
pub mod idview;
pub mod map;
pub mod nss;
pub mod pam;
pub mod sss_idmap;

use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use libc::c_char;
use slapi_r_plugin::ffi;
use slapi_r_plugin::prelude::*;
use slapi_r_plugin::search::SearchScope;
use slapi_r_plugin::{log_error, log_error_ext, slapi_r_plugin_hooks};

use crate::backend_shared::{SetConfig, ATTR_CONTAINER, ATTR_GROUP, CONFIG_FILTER};

/// Matches the C plugin's `SCAN_DELAY_SECS`: time to wait after startup before
/// re-running populate_set so that all source entries loaded by the initial
/// ldapadd have settled into the database.
const SCAN_DELAY_SECS: u64 = 5;

// ── Global plugin state ───────────────────────────────────────────────────────

struct PluginState {
    /// DN of this plugin's own config entry; set during `start()` via
    /// `SLAPI_TARGET_SDN`.  `SLAPI_PLUGIN_CONFIG_ENTRY` is NULL during the
    /// bootstrap phase in 389-ds 3.x, so we defer this to startup.
    plugin_base: std::sync::OnceLock<String>,
    /// All currently-active schema-compat set configurations.
    configs: RwLock<Vec<SetConfig>>,
    /// Set to `true` by `close` to signal the background priming thread.
    shutdown: Arc<AtomicBool>,
    /// Handle to the background priming thread, joined in `close`.
    priming_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

// SAFETY: SetConfig contains Vec<Sdn> where Sdn: Send + !Sync. All access to
// SetConfig is serialised by the RwLock, so PluginState is effectively Sync.
unsafe impl Sync for PluginState {}

static STATE: std::sync::OnceLock<Arc<PluginState>> = std::sync::OnceLock::new();

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Look up the configured search bases for the set named `set_name` within
/// the compat group `group`.
///
/// Returns `None` if the STATE is not yet initialised or no matching config
/// is found.  Called from `format::resolve_set_bases` to resolve cross-set
/// `referred`/`referred_r` lookups without threading configs through every
/// call frame.
pub(crate) fn lookup_set_bases(group: &str, set_name: &str) -> Option<Vec<slapi_r_plugin::dn::Sdn>> {
    let state = STATE.get()?;
    let lock = state.configs.read().ok()?;
    lock.iter()
        .find(|c| c.group == group && c.set == set_name)
        .map(|c| c.bases.to_vec())
}

/// Return `true` when `dn` falls one-level inside any managed container DN.
fn dn_in_container(dn: &str, configs: &[SetConfig]) -> bool {
    let Ok(sdn) = Sdn::try_from(dn) else { return false };
    configs.iter().any(|c| {
        let Ok(container) = Sdn::try_from(c.container_dn.as_str()) else {
            return false;
        };
        // SAFETY: both pointers are valid Slapi_DN*.
        unsafe { ffi::slapi_sdn_scope_test(sdn.as_ptr(), container.as_ptr(), 1) != 0 }
    })
}

/// Parse all `SetConfig` entries from `entry` and push them into `state.configs`,
/// also populating the map cache.  Called when a new schema-compat config entry
/// is detected in a post-add hook.
fn state_add_configs_from_entry(
    pb: &mut PblockRef,
    entry: &EntryRef,
    state: &PluginState,
    pid: PluginIdRef,
) {
    let groups = entry.get_attr_strings(ATTR_GROUP);
    let containers = entry.get_attr_strings(ATTR_CONTAINER);

    for group in &groups {
        let sets: Vec<&str> = if containers.is_empty() {
            vec![""]
        } else {
            containers.iter().map(String::as_str).collect()
        };
        for set in sets {
            if let Some(config) = backend_shared::read_set_config(entry, group, set, pid) {
                // Dedup check under read lock so populate_set (which triggers
                // internal searches and calls handle_pre_search) runs without
                // any state.configs lock held, avoiding intra-thread deadlock.
                let already = match state.configs.read() {
                    Ok(lock) => lock.iter().any(|c| c.group == config.group && c.set == config.set),
                    Err(_) => {
                        let _ = log_error!(ErrorLevel::Error,
                            "state_add_configs: configs RwLock is poisoned");
                        false
                    }
                };
                if !already {
                    backend::populate_set(pb, &config, pid);
                    match state.configs.write() {
                        Ok(mut lock) => {
                            if !lock.iter().any(|c| c.group == config.group && c.set == config.set) {
                                lock.push(config);
                            }
                        }
                        Err(_) => {
                            let _ = log_error!(ErrorLevel::Error,
                                "state_add_configs: configs RwLock is poisoned on write");
                        }
                    }
                }
            }
        }
    }
}

/// Remove all `SetConfig` entries matching `entry` from `state.configs`, and
/// clear the corresponding map entries.  Called when a config entry is deleted.
fn state_remove_configs_for_entry(entry: &EntryRef, state: &PluginState, pid: PluginIdRef) {
    let groups = entry.get_attr_strings(ATTR_GROUP);
    let containers = entry.get_attr_strings(ATTR_CONTAINER);

    backend::config_entry_delete(entry, pid);

    let mut write_lock = match state.configs.write() {
        Ok(lock) => lock,
        Err(_) => {
            let _ = log_error!(ErrorLevel::Error,
                "state_remove_configs: configs RwLock is poisoned");
            return;
        }
    };
    write_lock.retain(|c| {
            let group_matches = groups.iter().any(|g| {
                Sdn::try_from(g.as_str())
                    .is_ok_and(|sdn| sdn.to_ndn_string() == c.group)
            });
            let set_matches = if containers.is_empty() {
                c.set.is_empty()
            } else {
                containers.iter().any(|s| s == &c.set)
            };
            !(group_matches && set_matches)
        });
}


/// Shared logic for post-add / internal-post-add: update map for regular
/// entries, or rebuild configs for schema-compat config entries.
fn handle_post_add(pb: &mut PblockRef) -> Result<(), PluginError> {
    let state = STATE.get().ok_or(PluginError::GenericFailure)?;
    let pid = plugin_id();
    let Some(entry) = pb.get_post_op_entryref() else {
        return Ok(());
    };
    if backend_shared::is_config_entry(pb, &entry, state.plugin_base.get().map_or("", String::as_str)) {
        state_add_configs_from_entry(pb, &entry, state, pid);
    } else {
        let configs = state.configs.read().map_err(|_| PluginError::GenericFailure)?;
        backend::post_add_update(pb, &entry, &configs, pid);
    }
    Ok(())
}

/// Shared logic for post-modify: update map based on pre/post entries.
fn handle_post_modify(pb: &mut PblockRef) -> Result<(), PluginError> {
    let state = STATE.get().ok_or(PluginError::GenericFailure)?;
    let pid = plugin_id();
    let Some(e_pre) = pb.get_pre_op_entryref() else {
        return Ok(());
    };
    let Some(e_post) = pb.get_post_op_entryref() else {
        return Ok(());
    };
    let plugin_base = state.plugin_base.get().map_or("", String::as_str);
    if backend_shared::is_config_entry(pb, &e_post, plugin_base) {
        state_remove_configs_for_entry(&e_pre, state, pid);
        state_add_configs_from_entry(pb, &e_post, state, pid);
    } else {
        let configs = state.configs.read().map_err(|_| PluginError::GenericFailure)?;
        backend::post_modify_update(pb, &e_pre, &e_post, &configs, pid);
    }
    Ok(())
}

/// Shared logic for post-modrdn: update map for the rename.
fn handle_post_modrdn(pb: &mut PblockRef) -> Result<(), PluginError> {
    let state = STATE.get().ok_or(PluginError::GenericFailure)?;
    let pid = plugin_id();
    let Some(e_pre) = pb.get_pre_op_entryref() else {
        return Ok(());
    };
    let Some(e_post) = pb.get_post_op_entryref() else {
        return Ok(());
    };
    let configs = state.configs.read().map_err(|_| PluginError::GenericFailure)?;
    backend::post_modrdn_update(pb, &e_pre, &e_post, &configs, pid);
    Ok(())
}

/// Shared logic for post-delete: remove map entry and possibly a config.
fn handle_post_delete(pb: &mut PblockRef) -> Result<(), PluginError> {
    let state = STATE.get().ok_or(PluginError::GenericFailure)?;
    let pid = plugin_id();
    // For delete operations SLAPI_ENTRY_POST_OP (slot 53) is NULL; the deleted
    // entry is in SLAPI_ENTRY_PRE_OP (slot 52).
    let Some(entry) = pb.get_pre_op_entryref() else {
        return Ok(());
    };
    if backend_shared::is_config_entry(pb, &entry, state.plugin_base.get().map_or("", String::as_str)) {
        state_remove_configs_for_entry(&entry, state, pid);
    } else {
        let configs = state.configs.read().map_err(|_| PluginError::GenericFailure)?;
        backend::post_delete_update(pb, &entry, &configs);
    }
    Ok(())
}

/// Shared pre-write guard: reject writes that target a virtual entry inside a
/// managed container.  `get_dn` extracts the target DN from the pblock.
fn guard_write(pb: &mut PblockRef, dn: &str) -> Result<(), PluginError> {
    let state = STATE.get().ok_or(PluginError::GenericFailure)?;
    let configs = state.configs.read().map_err(|_| PluginError::GenericFailure)?;
    if dn_in_container(dn, &configs) {
        pb.reject_unwilling("Entry is inside a schema-compat-managed container")
    } else {
        Ok(())
    }
}

// ── Plugin impl ───────────────────────────────────────────────────────────────

/// Zero-sized plugin handle that implements [`SlapiPlugin3`].
///
/// All mutable state lives in the process-global [`STATE`] singleton so that
/// the struct itself needs no fields.  The [`slapi_r_plugin_hooks!`] macro
/// generates the extern-C trampolines that the DS dispatch table calls.
struct SchemaCompatPlugin;

impl SlapiPlugin3 for SchemaCompatPlugin {
    type TaskData = ();

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    /// Initialise the global [`STATE`] singleton and the map cache.
    ///
    /// Called once by the DS before any other hook.  `SLAPI_PLUGIN_CONFIG_ENTRY`
    /// is NULL at this point (389-ds 3.x bootstrap phase), so the plugin DN is
    /// obtained later in [`Self::start`] from `SLAPI_TARGET_SDN`.
    fn plugin_init(_pb: &mut PblockRef) -> Result<(), PluginError> {
        map::init();
        // SLAPI_PLUGIN_CONFIG_ENTRY is NULL during the 389-ds bootstrap phase
        // (dse.ldif loading).  The plugin DN is obtained in start() from
        // SLAPI_TARGET_SDN, matching the C plugin's plugin_startup() approach.
        let state = Arc::new(PluginState {
            plugin_base: std::sync::OnceLock::new(),
            configs: RwLock::new(Vec::new()),
            shutdown: Arc::new(AtomicBool::new(false)),
            priming_thread: Mutex::new(None),
        });
        let _ = STATE.set(state);
        Ok(())
    }

    /// Prime the map cache and optionally start the background re-prime thread.
    ///
    /// Reads the plugin DN from `SLAPI_TARGET_SDN`, then searches the DS for all
    /// one-level schema-compat config entries and calls [`backend::populate_set`]
    /// for each.  If no source entries were found (empty database), spawns a
    /// thread that sleeps [`SCAN_DELAY_SECS`] seconds and re-primes the cache
    /// once the initial `ldapadd` of source entries is expected to have finished.
    fn start(pb: &mut PblockRef) -> Result<(), PluginError> {
        let state = STATE.get().ok_or(PluginError::InvalidConfiguration)?;
        let pid = plugin_id();

        // Get the plugin DN from SLAPI_TARGET_SDN, which the server populates
        // during the startup phase (same as C plugin_startup reading SLAPI_TARGET_SDN).
        let dn = pb.get_target_dn_string().unwrap_or_default();
        let _ = state.plugin_base.set(dn);

        // Synchronous initial population using the hook's pblock.
        // Track how many source entries were found across all sets: if non-zero,
        // the database was pre-populated (e.g. via ldif2db) and the background
        // re-prime thread is unnecessary — skipping it avoids re-running
        // populate_set and reassigning sequence numbers.
        let mut startup_entry_count = 0usize;
        if let Ok(base) = Sdn::try_from(state.plugin_base.get().map_or("", String::as_str)) {
            let _ = Search::for_each(
                &base,
                SearchScope::Onelevel,
                CONFIG_FILTER,
                pid,
                |e| {
                    let groups = e.get_attr_strings(ATTR_GROUP);
                    let containers = e.get_attr_strings(ATTR_CONTAINER);
                    for group in &groups {
                        let sets: Vec<&str> = if containers.is_empty() {
                            vec![""]
                        } else {
                            containers.iter().map(String::as_str).collect()
                        };
                        for set in sets {
                            if let Some(config) =
                                backend_shared::read_set_config(e, group, set, pid)
                            {
                                startup_entry_count += backend::populate_set(pb, &config, pid);
                                if let Ok(mut lock) = state.configs.write() {
                                    lock.push(config);
                                }
                            }
                        }
                    }
                },
            );
        }

        // Background re-priming thread: sleeps SCAN_DELAY_SECS (matching the C
        // plugin's SCAN_DELAY_SECS=5) to let the initial ldapadd of source
        // entries complete, then re-runs populate_set for every config.
        //
        // When source entries were found during synchronous startup (startup_entry_count > 0),
        // the database was pre-populated before the server started (e.g. via ldif2db).
        // In that case the background re-prime is skipped: it would only re-assign
        // sequence numbers and produce incorrect results.
        //
        // When startup_entry_count == 0, the database was empty at plugin_start time
        // (the C plugin's original ldapadd flow), so we still need the thread.
        if startup_entry_count == 0 {
            let shutdown = Arc::clone(&state.shutdown);
            let handle = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(SCAN_DELAY_SECS));
                if shutdown.load(Ordering::Acquire) {
                    return;
                }
                let Some(plugin_state) = STATE.get() else { return };
                let Ok(configs_lock) = plugin_state.configs.read() else { return };
                let mut pb = slapi_r_plugin::pblock::Pblock::new();
                for config in &*configs_lock {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    backend::populate_set(&mut pb, config, pid);
                }
            });
            if let Ok(mut guard) = state.priming_thread.lock() {
                *guard = Some(handle);
            }
        }

        Ok(())
    }

    /// Signal the background priming thread to stop and wait for it to finish.
    ///
    /// Sets the atomic shutdown flag, then joins the thread handle stored in
    /// `state.priming_thread`.  Called by the DS during server shutdown.
    fn close(_pb: &mut PblockRef) -> Result<(), PluginError> {
        if let Some(state) = STATE.get() {
            state.shutdown.store(true, Ordering::Release);
            if let Ok(mut guard) = state.priming_thread.lock() {
                if let Some(handle) = guard.take() {
                    let _ = handle.join();
                }
            }
        }
        Ok(())
    }

    // ── Pre-search ────────────────────────────────────────────────────────────

    fn has_pre_search() -> bool {
        true
    }


    fn pre_search(pb: &mut PblockRef) -> Result<(), PluginError> {
        let state = STATE.get().ok_or(PluginError::GenericFailure)?;
        let configs = state.configs.read().map_err(|_| PluginError::GenericFailure)?;
        backend::handle_pre_search(pb, &configs)
    }

    // ── Pre-bind (PAM authentication) ─────────────────────────────────────────

    fn has_pre_bind() -> bool {
        true
    }

    /// Intercept bind requests that target NSS-sourced compat entries.
    ///
    /// Internal operations and binds outside all managed group subtrees are
    /// passed through immediately.  For NSS-backed entries, the plain-text
    /// bind password is forwarded to PAM via [`pam::do_pam_auth`].  On
    /// `LDAP_SUCCESS` (0) the connection DN and auth method are set on the
    /// SLAPI connection object; on `LDAP_NO_SUCH_OBJECT` (32) the stale cache
    /// entry is evicted.  In both cases the hook sends the LDAP result itself
    /// and returns [`PluginError::GenericFailure`] to suppress further DS
    /// processing of the bind.
    fn pre_bind(pb: &mut PblockRef) -> Result<(), PluginError> {
        if pb.is_internal_operation() {
            return Ok(());
        }

        let Some(target_sdn) = pb.get_target_sdn() else {
            return Ok(());
        };

        // Get the normalized target DN string.
        let target_ndn = unsafe {
            let p = ffi::slapi_sdn_get_ndn(target_sdn.as_ptr().cast());
            if p.is_null() {
                return Ok(());
            }
            CStr::from_ptr(p).to_str().unwrap_or("").to_owned()
        };
        if target_ndn.is_empty() {
            return Ok(());
        }

        let state = STATE.get().ok_or(PluginError::GenericFailure)?;
        let configs = state.configs.read().map_err(|_| PluginError::GenericFailure)?;

        let target_ptr = target_sdn.as_ptr().cast::<libc::c_void>();

        // Only intercept binds targeting our compat subtree.
        let in_scope = configs.iter().any(|c| {
            let Ok(group_sdn) = Sdn::try_from(c.group.as_str()) else {
                return false;
            };
            let group_ptr = group_sdn.as_ptr().cast::<libc::c_void>();
            unsafe { ffi::slapi_sdn_scope_test(target_ptr, group_ptr, 2) != 0 }
        });
        if !in_scope {
            return Ok(());
        }

        // Walk all config maps to find the entry matching the target NDN.
        // For NSS entries, `id` == `entry_ndn`, so a string comparison suffices.
        let mut found: Option<(
            String, // uid attribute value (may be empty for groups)
            String, // config.group
            String, // config.set
        )> = None;

        'outer: for config in configs.iter() {
            map::for_each_entry(&config.group, &config.set, |id, bd| {
                if id != target_ndn {
                    return true;
                }
                let Some(synth) = bd.and_then(|b| b.downcast_ref::<backend::SynthEntry>()) else {
                    return true;
                };
                if !synth.is_nss {
                    return true; // LDAP-sourced: let DS handle auth
                }
                // Extract uid attribute while holding the map read lock.
                let uid = unsafe {
                    let c_uid = c"uid";
                    let p =
                        ffi::slapi_entry_attr_get_charptr(synth.raw_entry(), c_uid.as_ptr());
                    if p.is_null() {
                        String::new()
                    } else {
                        let s = CStr::from_ptr(p).to_str().unwrap_or("").to_owned();
                        // slapi_entry_attr_get_charptr returns a strdup'd copy.
                        let mut vp = p.cast::<libc::c_void>();
                        ffi::slapi_ch_free(ptr::addr_of_mut!(vp));
                        s
                    }
                };
                found = Some((uid, config.group.clone(), config.set.clone()));
                false // stop iteration
            });
            if found.is_some() {
                break 'outer;
            }
        }

        drop(configs); // release config read lock before PAM (may be slow)

        if let Some((uid, group, set)) = found {
            // Get the bind password from the pblock.
            let password = pb
                .get_bind_credentials()
                .and_then(|bv| bv.to_utf8_string())
                .unwrap_or_default();

            let pam_user = if uid.is_empty() {
                "(schema compat plugin invalid bind uid)".to_owned()
            } else {
                uid
            };

            let ldap_result = pam::do_pam_auth(&pam_user, &password);

            if ldap_result == 32 {
                // LDAP_NO_SUCH_OBJECT: evict the stale NSS entry.
                map::unset_entry(&group, &set, &target_ndn);
            } else if ldap_result == 0 {
                // LDAP_SUCCESS: set CONN_DN and CONN_AUTHMETHOD on the connection.
                // SLAPI_CONN_DN (143) takes ownership of a strdup'd string.
                // SLAPI_CONN_AUTHMETHOD (746) takes a static "SIMPLE" string.
                if let Ok(c_ndn) = CString::new(target_ndn.as_str()) {
                    let conn_dn = unsafe { ffi::slapi_ch_strdup(c_ndn.as_ptr()) };
                    unsafe {
                        ffi::slapi_pblock_set(pb.as_mut_ptr(), 143, conn_dn.cast());
                        ffi::slapi_pblock_set(
                            pb.as_mut_ptr(),
                            746,
                            c"SIMPLE".as_ptr().cast::<libc::c_void>().cast_mut(),
                        );
                    }
                }
            }

            unsafe {
                ffi::slapi_send_ldap_result(
                    pb.as_mut_ptr(),
                    ldap_result,
                    ptr::null(),
                    ptr::null(),
                    0,
                    ptr::null(),
                );
            }
            return Err(PluginError::GenericFailure); // plugin consumed the bind
        }

        Ok(())
    }

    // ── Pre-compare / pre-extop (pass-through) ────────────────────────────────

    fn has_pre_compare() -> bool {
        true
    }

    fn pre_compare(_pb: &mut PblockRef) -> Result<(), PluginError> {
        Ok(())
    }

    fn has_pre_extop() -> bool {
        false
    }

    // ── Pre-add ───────────────────────────────────────────────────────────────

    fn has_pre_add() -> bool {
        true
    }

    fn pre_add(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_op_add_entryref()
            .map(|e| e.get_sdnref().to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    fn has_betxn_pre_add() -> bool {
        true
    }

    fn betxn_pre_add(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_op_add_entryref()
            .map(|e| e.get_sdnref().to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    fn has_be_pre_add() -> bool {
        true
    }

    fn be_pre_add(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_op_add_entryref()
            .map(|e| e.get_sdnref().to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    // ── Pre-modify ────────────────────────────────────────────────────────────

    fn has_pre_modify() -> bool {
        true
    }

    fn pre_modify(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    fn has_betxn_pre_modify() -> bool {
        true
    }

    fn betxn_pre_modify(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    fn has_be_pre_modify() -> bool {
        true
    }

    fn be_pre_modify(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    // ── Pre-modrdn ────────────────────────────────────────────────────────────

    fn has_pre_modrdn() -> bool {
        true
    }

    fn pre_modrdn(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    fn has_betxn_pre_modrdn() -> bool {
        true
    }

    fn betxn_pre_modrdn(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    fn has_be_pre_modrdn() -> bool {
        true
    }

    fn be_pre_modrdn(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    // ── Pre-delete ────────────────────────────────────────────────────────────

    fn has_pre_delete() -> bool {
        true
    }

    fn pre_delete(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    fn has_betxn_pre_delete() -> bool {
        true
    }

    fn betxn_pre_delete(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    fn has_be_pre_delete() -> bool {
        true
    }

    fn be_pre_delete(pb: &mut PblockRef) -> Result<(), PluginError> {
        let dn = pb
            .get_target_sdn()
            .map(|s| s.to_dn_string())
            .unwrap_or_default();
        guard_write(pb, &dn)
    }

    // ── Post-add ──────────────────────────────────────────────────────────────
    //
    // With `nsslapd-pluginbetxn: on` (required by all 389-ds 3.x deployments),
    // ALL write synthesis happens in `betxn_post_*` hooks, inside the LMDB
    // transaction.  Registering non-betxn `post_*` / `internal_post_*` hooks
    // as well would create a second `postoperation` sub-plugin in the dispatch
    // chain, which interacts badly with other betxn-aware plugins (e.g. memberof)
    // that also register both betxn and non-betxn post hooks.  Keep ONLY the
    // betxn variants; the `postoperation` / `internalpostoperation` sub-plugins
    // are intentionally not created.

    fn has_post_add() -> bool { false }
    fn has_internal_post_add() -> bool { false }

    fn has_betxn_post_add() -> bool {
        true
    }

    fn betxn_post_add(pb: &mut PblockRef) -> Result<(), PluginError> {
        handle_post_add(pb)
    }

    fn has_be_post_add() -> bool {
        false
    }

    // ── Post-modify ───────────────────────────────────────────────────────────

    fn has_post_modify() -> bool { false }
    fn has_internal_post_modify() -> bool { false }

    fn has_betxn_post_modify() -> bool {
        true
    }

    fn betxn_post_modify(pb: &mut PblockRef) -> Result<(), PluginError> {
        handle_post_modify(pb)
    }

    fn has_be_post_modify() -> bool {
        false
    }

    // ── Post-modrdn ───────────────────────────────────────────────────────────

    fn has_post_modrdn() -> bool { false }
    fn has_internal_post_modrdn() -> bool { false }

    fn has_betxn_post_modrdn() -> bool {
        true
    }

    fn betxn_post_modrdn(pb: &mut PblockRef) -> Result<(), PluginError> {
        handle_post_modrdn(pb)
    }

    fn has_be_post_modrdn() -> bool {
        false
    }

    // ── Post-delete ───────────────────────────────────────────────────────────

    fn has_post_delete() -> bool { false }
    fn has_internal_post_delete() -> bool { false }

    fn has_betxn_post_delete() -> bool {
        true
    }

    fn betxn_post_delete(pb: &mut PblockRef) -> Result<(), PluginError> {
        handle_post_delete(pb)
    }

    fn has_be_post_delete() -> bool {
        false
    }
}

// ── Plugin registration ───────────────────────────────────────────────────────

// Macro prefix "sch_compat" generates `sch_compat_plugin_init`.
// The `#[no_mangle]` wrapper below exposes the DS-facing symbol name
// "schema_compat_plugin_init" that matches the plugin config entry.
slapi_r_plugin_hooks!(sch_compat, SchemaCompatPlugin);

#[no_mangle]
pub extern "C" fn schema_compat_plugin_init(raw_pb: *const libc::c_void) -> i32 {
    sch_compat_plugin_init(raw_pb)
}
