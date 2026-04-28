//! # `slapi_r_plugin` — safe Rust bindings for 389 Directory Server plugins
//!
//! This crate provides safe, ergonomic Rust bindings for the 389 Directory Server
//! (389-ds) SLAPI plugin API.  It wraps the raw C `Slapi_*` types and function
//! pointers with idiomatic Rust types, and generates the required `extern "C"`
//! trampolines automatically via the [`slapi_r_plugin_hooks!`] macro.
//!
//! Plugin crates depend only on this crate plus `libc` and `pastey`; all
//! `slapi_*` symbols are left undefined in the cdylib and resolved at
//! `dlopen` time from the running `slapd` process.
//!
//! ---
//!
//! ## Quick start
//!
//! ```toml
//! # Cargo.toml
//! [lib]
//! crate-type = ["cdylib"]
//!
//! [dependencies]
//! slapi_r_plugin = { path = "…" }
//! libc    = "0.2"    # required by slapi_r_plugin_hooks! macro
//! pastey  = "0.2"    # required by slapi_r_plugin_hooks! macro
//! ```
//!
//! ```rust,ignore
//! #![allow(clippy::not_unsafe_ptr_arg_deref)]
//!
//! use libc::c_char;   // required by slapi_r_plugin_hooks!
//! use slapi_r_plugin::prelude::*;
//! use slapi_r_plugin::{log_error, log_error_ext, slapi_r_plugin_hooks};
//!
//! struct MyPlugin;
//!
//! impl SlapiPlugin3 for MyPlugin {
//!     type TaskData = ();
//!
//!     fn start(_pb: &mut PblockRef) -> Result<(), PluginError> { Ok(()) }
//!     fn close(_pb: &mut PblockRef) -> Result<(), PluginError> { Ok(()) }
//!
//!     fn has_betxn_pre_add() -> bool { true }
//!
//!     fn betxn_pre_add(pb: &mut PblockRef) -> Result<(), PluginError> {
//!         let e = pb.get_op_add_entryref()?;
//!         log_error!(ErrorLevel::Notice, "betxn_pre_add: dn={}",
//!                    e.get_sdnref().to_dn_string());
//!         Ok(())
//!     }
//! }
//!
//! slapi_r_plugin_hooks!(my_plugin, MyPlugin);
//!
//! // Alias for a legacy DS config entry (nsslapd-pluginInitfunc: myplug_init)
//! #[no_mangle]
//! pub extern "C" fn myplug_init(raw_pb: *const libc::c_void) -> i32 {
//!     my_plugin_plugin_init(raw_pb)
//! }
//! ```
//!
//! ---
//!
//! ## DS config entry
//!
//! DS discovers plugins from LDAP entries under `cn=plugins,cn=config`.  Add
//! one entry per plugin shared library:
//!
//! ```text
//! dn: cn=My Plugin,cn=plugins,cn=config
//! objectClass: top
//! objectClass: nsslapdPlugin
//! objectClass: extensibleObject
//! cn: My Plugin
//! nsslapd-pluginDescription: My plugin does X
//! nsslapd-pluginEnabled: on
//! nsslapd-pluginId: my-plugin
//! nsslapd-pluginInitfunc: my_plugin_plugin_init
//! nsslapd-pluginPath: libmy_plugin.so
//! nsslapd-pluginType: preoperation
//! nsslapd-pluginVendor: Your Organisation
//! nsslapd-pluginVersion: 1.0
//! nsslapd-plugin-depends-on-type: database
//! ```
//!
//! `nsslapd-pluginPath` is resolved relative to the DS plugins directory
//! (typically `/usr/lib64/dirsrv/plugins/`); an absolute path also works.
//!
//! `nsslapd-pluginInitfunc` must name the `#[no_mangle]` symbol DS calls at
//! `dlopen` time.  `slapi_r_plugin_hooks!(my_plugin, MyPlugin)` generates
//! `my_plugin_plugin_init`.  To preserve an existing C plugin's init symbol:
//!
//! ```rust,ignore
//! #[no_mangle]
//! pub extern "C" fn legacy_init(pb: *const libc::c_void) -> i32 {
//!     my_plugin_plugin_init(pb)
//! }
//! ```
//!
//! Valid `nsslapd-pluginType` values:
//!
//! | Type | Hook family |
//! |------|-------------|
//! | `preoperation` | `pre_*` (client-visible ops, before the backend) |
//! | `betxnpreoperation` | `betxn_pre_*` (inside a backend transaction) |
//! | `bepreoperation` | `be_pre_*` |
//! | `postoperation` | `post_*` |
//! | `betxnpostoperation` | `betxn_post_*` |
//! | `bepostoperation` | `be_post_*` |
//! | `extendedop` | `extop` |
//! | `pwdstoragescheme` | password storage scheme |
//!
//! A plugin that registers both `pre_*` and `post_*` hooks declares type
//! `preoperation`; the macro automatically creates a linked `postoperation`
//! child sub-plugin (see [Sub-plugin registration]).
//!
//! ---
//!
//! ## The `SlapiPlugin3` trait
//!
//! All plugins implement [`plugin::SlapiPlugin3`].  Most methods have default
//! implementations (returning an error or `false`); override only what your
//! plugin needs.
//!
//! ### Lifecycle methods
//!
//! `start` and `close` have no default and **must** be implemented.
//!
//! | Method | When called |
//! |--------|-------------|
//! | `plugin_init(pb)` | During DS startup; register OID lists and read config. Defaults to `Ok(())`. |
//! | `start(pb)` | After all plugins are initialised; perform runtime setup. |
//! | `close(pb)` | Server shutdown; release resources. |
//!
//! ### Hook guard + hook pairs
//!
//! Enable a hook by returning `true` from its guard method.  All guards
//! default to `false`; all hooks default to `Err(PluginError::Unimplemented)`.
//!
//! | Guard | Hook | DS plugin type |
//! |-------|------|----------------|
//! | `has_pre_bind()` | `pre_bind()` | preoperation |
//! | `has_pre_add()` | `pre_add()` | preoperation |
//! | `has_pre_modify()` | `pre_modify()` | preoperation |
//! | `has_pre_modrdn()` | `pre_modrdn()` | preoperation |
//! | `has_pre_delete()` | `pre_delete()` | preoperation |
//! | `has_internal_pre_add()` | `internal_pre_add()` | internalpreoperation |
//! | `has_internal_pre_modify()` | `internal_pre_modify()` | internalpreoperation |
//! | `has_be_pre_add()` | `be_pre_add()` | bepreoperation |
//! | `has_be_pre_modify()` | `be_pre_modify()` | bepreoperation |
//! | `has_be_pre_modrdn()` | `be_pre_modrdn()` | bepreoperation |
//! | `has_be_pre_delete()` | `be_pre_delete()` | bepreoperation |
//! | `has_betxn_pre_add()` | `betxn_pre_add()` | betxnpreoperation |
//! | `has_betxn_pre_modify()` | `betxn_pre_modify()` | betxnpreoperation |
//! | `has_betxn_pre_modrdn()` | `betxn_pre_modrdn()` | betxnpreoperation |
//! | `has_betxn_pre_delete()` | `betxn_pre_delete()` | betxnpreoperation |
//! | `has_post_bind()` | `post_bind()` | postoperation |
//! | `has_post_add()` | `post_add()` | postoperation |
//! | `has_post_modify()` | `post_modify()` | postoperation |
//! | `has_post_modrdn()` | `post_modrdn()` | postoperation |
//! | `has_post_delete()` | `post_delete()` | postoperation |
//! | `has_internal_post_add()` | `internal_post_add()` | internalpostoperation |
//! | `has_internal_post_modify()` | `internal_post_modify()` | internalpostoperation |
//! | `has_internal_post_modrdn()` | `internal_post_modrdn()` | internalpostoperation |
//! | `has_internal_post_delete()` | `internal_post_delete()` | internalpostoperation |
//! | `has_be_post_add()` | `be_post_add()` | bepostoperation |
//! | `has_be_post_modify()` | `be_post_modify()` | bepostoperation |
//! | `has_be_post_modrdn()` | `be_post_modrdn()` | bepostoperation |
//! | `has_be_post_delete()` | `be_post_delete()` | bepostoperation |
//! | `has_betxn_post_add()` | `betxn_post_add()` | betxnpostoperation |
//! | `has_betxn_post_modify()` | `betxn_post_modify()` | betxnpostoperation |
//! | `has_betxn_post_modrdn()` | `betxn_post_modrdn()` | betxnpostoperation |
//! | `has_betxn_post_delete()` | `betxn_post_delete()` | betxnpostoperation |
//! | `has_extop()` | `extop()` | extendedop |
//!
//! **Note on `extop`**: the hook returns `i32` (not `Result`) to allow
//! returning `SLAPI_PLUGIN_EXTENDED_SENT_RESULT` (−1) when the plugin has
//! already called `pb.send_ldap_result()` itself.
//!
//! ### Sub-plugin registration
//!
//! DS restricts which pblock slots each plugin type may write during
//! `_plugin_init`.  A `preoperation` init pblock only accepts preoperation
//! slots; setting `InternalPreAdd` (420) or `PostAdd` (507) there causes
//! `slapi_pblock_set` to return non-zero and the init to fail.
//!
//! The macro handles this automatically: when `has_internal_pre_*()` or
//! `has_post_*()` returns `true`, it calls
//! [`plugin::register_plugin_ext_group`] to register a child sub-plugin of
//! type `internalpreoperation` or `postoperation`, linked to the parent by
//! the parent's plugin identity so they share the parent's enabled/disabled
//! state.
//!
//! ---
//!
//! ## The `slapi_r_plugin_hooks!` macro
//!
//! ```rust,ignore
//! slapi_r_plugin_hooks!(my_plugin, MyPlugin);
//! ```
//!
//! Generates:
//!
//! * **`my_plugin_PLUGINID`** — `static mut *const c_void`; set by DS during
//!   init, holds the plugin identity token.
//! * **`plugin_id() -> PluginIdRef`** — reads `my_plugin_PLUGINID`; use this
//!   wherever a `PluginIdRef` is required.
//! * **`my_plugin_plugin_init`** — `#[no_mangle] extern "C"` function that DS
//!   calls at startup; registers all enabled hooks and sub-plugins.
//! * `extern "C"` trampolines for each enabled hook.
//!
//! **Required imports** in the calling crate (the macro expands these names):
//!
//! ```rust,ignore
//! use libc::c_char;
//! use slapi_r_plugin::{log_error_ext, slapi_r_plugin_hooks};
//! ```
//!
//! ### Plugin identity and `plugin_id()`
//!
//! Every internal LDAP operation must carry the plugin identity token so that
//! DS access-control and audit logging work correctly.  Pass `plugin_id()` to
//! every [`search::Search`], [`modify::Modify`], and
//! [`search::search_get_entry`] call.
//!
//! > **Pitfall**: DS does *not* set `SLAPI_PLUGIN_IDENTITY` on the pblock
//! > passed to `start()` or `close()`.  Calling `pb.get_plugin_identity()` in
//! > those methods returns `NULL` and any subsequent internal LDAP operation
//! > will fail with "Component identity is NULL" / error 53.  Always use
//! > `plugin_id()` (the macro-generated helper) for internal operations in
//! > lifecycle methods.
//!
//! ---
//!
//! ## Reading plugin configuration
//!
//! Per-plugin configuration is stored as extra attributes on the plugin's own
//! LDAP entry.  During [`plugin::SlapiPlugin3::plugin_init`] the pblock carries the
//! config entry in `SLAPI_PLUGIN_CONFIG_ENTRY` (slot 52); read it with
//! `pb.get_plugin_config_entryref()`:
//!
//! ```rust,ignore
//! fn plugin_init(pb: &mut PblockRef) -> Result<(), PluginError> {
//!     let cfg = pb.get_plugin_config_entryref()
//!         .ok_or(PluginError::InvalidConfiguration)?;
//!     let base_dn = cfg.get_attr_charptr("nsslapd-basedn")
//!         .ok_or(PluginError::InvalidConfiguration)?;
//!     // Store for later use — see "Global plugin state" below.
//!     CONFIG.set(Config { base_dn }).ok();
//!     Ok(())
//! }
//! ```
//!
//! During `start()`, `pb.get_target_dn_string()` returns the plugin entry's
//! DN — useful when searching the plugin's own config subtree.
//!
//! ---
//!
//! ## Global plugin state
//!
//! Most plugins keep per-process state (config, realm, base DNs).  Choose the
//! synchronisation primitive that matches the mutability pattern:
//!
//! | Pattern | Use when |
//! |---------|----------|
//! | [`std::sync::OnceLock`] | Config read once at start-up; never changes |
//! | [`std::sync::RwLock`] | Config reloaded at runtime; concurrent reads needed |
//! | `Mutex<Option<S>>` + [`with_plugin_state!`] | Mutable state; may not be initialised yet |
//!
//! ### `OnceLock` — immutable config
//!
//! ```rust,ignore
//! use std::sync::OnceLock;
//! struct Config { base_dn: String }
//! static CONFIG: OnceLock<Config> = OnceLock::new();
//!
//! fn plugin_init(pb: &mut PblockRef) -> Result<(), PluginError> {
//!     let cfg = pb.get_plugin_config_entryref()
//!         .ok_or(PluginError::InvalidConfiguration)?;
//!     let base_dn = cfg.get_attr_charptr("nsslapd-basedn")
//!         .ok_or(PluginError::InvalidConfiguration)?;
//!     CONFIG.set(Config { base_dn }).ok();
//!     Ok(())
//! }
//! ```
//!
//! ### `RwLock` — reloadable config
//!
//! ```rust,ignore
//! use std::sync::RwLock;
//! static RULES: RwLock<Vec<Rule>> = RwLock::new(Vec::new());
//!
//! fn load_config() -> Result<(), PluginError> {
//!     let mut new_rules = Vec::new();
//!     // … populate via Search::for_each …
//!     *RULES.write().map_err(|_| PluginError::LockError)? = new_rules;
//!     Ok(())
//! }
//!
//! fn post_modify(pb: &mut PblockRef) -> Result<(), PluginError> {
//!     if let Some(dn) = pb.get_target_dn_string() {
//!         if dn_is_config_subtree(&dn) {
//!             let _ = load_config();
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! ### `Mutex<Option<S>>` + `with_plugin_state!`
//!
//! [`with_plugin_state!`] locks the mutex, unwraps the `Option`, applies a
//! closure, and releases the lock — all in one expression.  Returns `None`
//! when the inner `Option` is empty (plugin not yet started, or in a degraded
//! state).  The lock is released before the macro yields, so no guard is held
//! across FFI calls.
//!
//! ```rust,ignore
//! use slapi_r_plugin::with_plugin_state;
//! use std::sync::Mutex;
//!
//! struct PluginState { realm: String }
//! static STATE: Mutex<Option<PluginState>> = Mutex::new(None);
//!
//! fn start(_pb: &mut PblockRef) -> Result<(), PluginError> {
//!     *STATE.lock().unwrap() = Some(PluginState { realm: "EXAMPLE.COM".into() });
//!     Ok(())
//! }
//!
//! fn extop(pb: &mut PblockRef) -> i32 {
//!     let realm = match with_plugin_state!(STATE, |s| Some(s.realm.clone())) {
//!         Some(r) => r,
//!         None => {
//!             pb.send_ldap_result(1, Some("Plugin not initialised"));
//!             return -1; // SLAPI_PLUGIN_EXTENDED_SENT_RESULT
//!         }
//!     };
//!     // … use realm …
//!     0
//! }
//! ```
//!
//! ---
//!
//! ## Searching
//!
//! All internal searches use `slapi_search_internal_set_pb_ext` +
//! `slapi_search_internal_callback_pb`.  DS calls the entry callback
//! synchronously (on the same thread, inside
//! `slapi_search_internal_callback_pb`), so no `Send` or `'static` bounds are
//! placed on the closure.
//!
//! For single-entry DN lookups, [`search::Search::get_entry`] (and the
//! equivalent free function [`search::search_get_entry`]) use the simpler
//! `slapi_search_internal_get_entry` API instead.
//!
//! ### Closure-based APIs
//!
//! [`search::Search`] offers three closure APIs — prefer these over the legacy
//! `Search::new_map_entry` / raw `extern "C"` callback pattern.
//!
//! | Method | Closure bound | Purpose |
//! |--------|---------------|---------|
//! | `Search::for_each` | `FnMut(&EntryRef)` | Side effects per entry; can capture `&mut` directly. |
//! | `Search::collect` | `Fn(&EntryRef) -> Option<T>` | Map each entry to `T`; accumulation is handled internally. |
//! | `Search::find_first` | `Fn(&EntryRef) -> Option<T>` | Return the first mapped value. |
//!
//! `collect` and `find_first` both delegate to `for_each` internally.  Because
//! the mapping closure `f` is called from within a `FnMut` in `for_each`, it
//! must itself be `Fn`.  If your closure needs mutable state (e.g. accumulating
//! side-effects beyond the return value), use `for_each` directly, or wrap the
//! state in a `RefCell` and use `collect`.
//!
//! ```rust,ignore
//! // Map a field from every matching entry (Fn closure, no mutation needed).
//! let fqdns = Search::collect::<String, _>(
//!     &base_sdn, SearchScope::Subtree, "(objectClass=ipaHost)",
//!     plugin_id(),
//!     |e| e.get_attr_charptr("fqdn"),
//! )?;
//!
//! // Accumulate OwnedEntry values — use for_each (FnMut) for simplicity.
//! let mut entries: Vec<OwnedEntry> = Vec::new();
//! Search::for_each(
//!     &base_sdn, SearchScope::Subtree, "(objectClass=*)",
//!     plugin_id(),
//!     |e| entries.push(e.dup()),
//! )?;
//!
//! // Same with collect + RefCell (necessary when Fn is required by the API).
//! let acc = std::cell::RefCell::new(Vec::new());
//! Search::collect::<(), _>(
//!     &base_sdn, SearchScope::Subtree, "(objectClass=*)",
//!     plugin_id(),
//!     |e| { acc.borrow_mut().push(e.dup()); None },
//! )?;
//! let entries = acc.into_inner();
//!
//! // Fetch the first matching entry.
//! let host: Option<OwnedEntry> = Search::find_first(
//!     &base_sdn, SearchScope::Subtree, "(fqdn=web.example.com)",
//!     plugin_id(),
//!     |e| Some(e.dup()),
//! )?;
//!
//! // Fetch a single entry by DN.
//! let entry: OwnedEntry = Search::get_entry(&target_sdn, plugin_id())?;
//! ```
//!
//! ---
//!
//! ## Entries
//!
//! [`entry::EntryRef`] is a borrowed reference to a DS entry (DS owns the
//! memory).  [`entry::OwnedEntry`] is an owned copy freed via
//! `slapi_entry_free` on drop.  `OwnedEntry` derefs to `EntryRef`, so all
//! `EntryRef` methods are available on both.
//!
//! ### Attribute accessors
//!
//! | Method | Returns |
//! |--------|---------|
//! | `get_attr_charptr(attr)` | `Option<String>` — first value as UTF-8 |
//! | `get_attr_strings(attr)` | `Vec<String>` — all values |
//! | `get_attr_int(attr)` | `i32` — first value (0 if absent) |
//! | `get_attr_ulong(attr)` | `u64` — first value (0 if absent) |
//! | `get_attr_longlong(attr)` | `i64` — first value (0 if absent) |
//! | `get_attr_bool(attr)` | `bool` — first value (false if absent) |
//! | `has_objectclass(cls)` | `bool` |
//! | `get_objectclasses()` | `Vec<String>` |
//! | `contains_attr(attr)` | `bool` — attribute is present |
//! | `attr_has_value(attr, val)` | `bool` — a value equals `val` |
//! | `attr_numvalues(attr)` | `i32` — number of values |
//! | `get_vattr(attr)` | `Option<VirtualAttr>` — virtual attribute |
//! | `get_sdnref()` | `SdnRef` — the entry's DN |
//! | `get_password_ext()` | `Option<ValueArrayRef>` — clear-text password stashed by DS |
//! | `dup()` | `OwnedEntry` — deep copy |
//!
//! `get_password_ext()` retrieves the clear-text password stored by DS's
//! internal password infrastructure (`slapi_pw_set_entry_ext`) during a
//! pre-modify operation.  Combine with [`value::ValueArrayRef::contains_password`]
//! to verify an old password in a self-change handler:
//!
//! ```rust,ignore
//! let ok = entry.get_password_ext()
//!     .is_some_and(|va| va.contains_password(old_pw.as_bytes()));
//! ```
//!
//! Mutation methods: `set_attr_charptr`, `add_string`, `delete_attr`,
//! `add_value`, `set_sdn`, `apply_mods_raw`.
//!
//! [`entry::VirtualAttr`] wraps `slapi_vattr_values_get` results (freed on
//! drop).  Call `.first_string()` to read the first value.
//!
//! ---
//!
//! ## Modifying entries
//!
//! [`modify::SlapiMods`] is a builder for an LDAP modification list.
//! [`modify::Modify`] wraps an internal-modify pblock and executes it.
//!
//! | Method | Description |
//! |--------|-------------|
//! | `SlapiMods::new()` | Create an empty modification list |
//! | `mods.add(attr, val)` | Add a value (`LDAP_MOD_ADD`) |
//! | `mods.replace(attr, val)` | Replace all values (`LDAP_MOD_REPLACE`) |
//! | `mods.add_string(modtype, attr, val)` | Add or replace with an explicit `ModType` |
//! | `mods.append(modtype, attr, vals)` | Append a `ValueArray` |
//! | `mods.delete_value(attr, val)` | Delete a specific value |
//! | `mods.delete_attr(attr)` | Delete the entire attribute |
//! | `mods.set_date(source, attr, time, remove)` | Set or clear a generalised-time attribute |
//! | `Modify::new(&sdn, mods, plugin_id())?.execute()?` | Two-step modify |
//! | `Modify::apply(dn, mods, plugin_id())?` | One-call convenience wrapper |
//!
//! ```rust,ignore
//! let mut mods = SlapiMods::new();
//! mods.add("krbPrincipalName", &principal);
//! mods.add("objectClass", "krbPrincipalAux");
//! mods.replace("ipaNTSecurityIdentifier", &sid);
//! mods.delete_attr("krbLastPwdChange");
//!
//! // One-call convenience (avoids building an Sdn separately):
//! Modify::apply(&target_dn, mods, plugin_id())?;
//! ```
//!
//! ---
//!
//! ## Parameter block (`PblockRef`)
//!
//! [`pblock::PblockRef`] exposes the SLAPI parameter block for the current
//! operation.  The available slots depend on the hook type.
//!
//! ### Common getters
//!
//! | Method | Available in |
//! |--------|--------------|
//! | `get_target_sdn()` | all hooks |
//! | `get_conn_dn()` | all hooks — bind DN of the connection |
//! | `get_is_replicated_operation()` | all hooks |
//! | `is_internal_operation()` | all hooks |
//! | `get_op_ssf()` | all hooks — Security Strength Factor |
//! | `get_op_add_entryref()` | `pre_add`, `betxn_pre_add` |
//! | `get_pre_op_entryref()` | `pre_modify`, `pre_delete`, `betxn_pre_*` |
//! | `get_post_op_entryref()` | `post_add`, `post_modify`, `post_delete`, `post_modrdn` |
//! | `get_modify_mods_raw()` | `pre_modify`, `betxn_pre_modify` |
//! | `get_plugin_config_entryref()` | `plugin_init` — the plugin's config entry |
//! | `get_result_code()` | `post_bind` — LDAP result of the bind |
//! | `get_extop_req_oid()` | `extop` — OID of the extended request |
//! | `get_extop_req_value()` | `extop` — BER value of the extended request |
//! | `set_extop_ret_oid(oid)` | `extop` — OID to include in the response |
//! | `set_extop_ret_value(bv)` | `extop` — value to include in the response |
//! | `add_response_control(oid, val, critical)` | `extop` — attach a server control to the response |
//! | `check_access(bind_dn, entry, attr, access)` | all hooks — ACL evaluation via `slapi_access_allowed`; returns `LDAP_SUCCESS` (0) if granted |
//!
//! > **Note on `get_post_op_entryref()`**: this reads pblock slot 53
//! > (`SLAPI_ENTRY_POST_OP`), which DS sets in all `POST_*` hooks to the
//! > committed entry.  Do *not* perform an extra internal search for the entry
//! > in a post-op hook — use this getter instead.
//!
//! ### Sending results / rejecting operations
//!
//! ```rust,ignore
//! // One-call rejection helpers (set LDAP result + return Err):
//! return pb.reject(49, "Invalid credentials");          // any LDAP code
//! return pb.reject_unwilling("Not in this state");      // LDAP 53
//! return pb.reject_constraint("Value violates policy"); // LDAP 19
//!
//! // Low-level (useful in extop handlers that return i32):
//! pb.send_ldap_result(32, Some("No such object"));
//! return SLAPI_PLUGIN_EXTENDED_SENT_RESULT;
//! ```
//!
//! ---
//!
//! ## Distinguished names
//!
//! [`dn::Sdn`] is an owned SLAPI DN (freed on drop via `slapi_sdn_free`).
//! [`dn::SdnRef`] is a borrowed reference (DS owns the memory).
//! `Sdn` derefs to `SdnRef`; `Sdn` is `Send`.
//!
//! ```rust,ignore
//! let sdn = Sdn::try_from("cn=accounts,dc=example,dc=com")
//!     .map_err(|_| PluginError::InvalidConfiguration)?;
//! let s   = sdn.to_dn_string();
//! let sub = child_sdn.is_below_suffix(&sdn);  // slapi_sdn_issuffix
//! let par = sdn.is_parent_of(&child_sdn);     // slapi_sdn_isparent
//!
//! // DS-owned pointer valid for server lifetime — do not free.
//! let be_suf: Option<SdnRef> = sdn.backend_suffix();
//! ```
//!
//! `dn_is_root(dn: &str) -> bool` — true if `dn` is the Directory Manager DN.
//!
//! ---
//!
//! ## Logging
//!
//! ```rust,ignore
//! log_error!(ErrorLevel::Notice,  "plugin started realm={}", realm);
//! log_error!(ErrorLevel::Warning, "missing attr: {}", attr);
//! log_error!(ErrorLevel::Error,   "search failed: {:?}", err);
//! ```
//!
//! [`log::ErrorLevel`] variants correspond to `SLAPI_LOG_*` in
//! `slapi-plugin.h`.  Commonly used: `Fatal`, `Error`, `Warning`, `Notice`,
//! `Info`, `Debug`, `Plugin`, `Repl`, `Cache`, `Acl`, `PwdPolicy`, `Emerg`,
//! `Alert`, `Crit`, `Trace`.
//!
//! Both `log_error` and `log_error_ext` must be in scope in the calling crate
//! because the `slapi_r_plugin_hooks!` macro references `log_error_ext`
//! directly in its generated trampolines.
//!
//! ---
//!
//! ## Live config reload (DSE callbacks)
//!
//! Register a DSE callback so DS notifies the plugin when its config entry is
//! modified — no server restart required.  Call
//! `ffi::slapi_config_register_callback` from [`plugin::SlapiPlugin3::start`]:
//!
//! ```rust,ignore
//! use slapi_r_plugin::ffi;
//! use slapi_r_plugin::prelude::*;
//!
//! unsafe extern "C" fn on_config_modify(
//!     _pb:       *const libc::c_void,
//!     _e_before: *const libc::c_void,
//!     e_after:   *const libc::c_void,
//!     _err:      *const libc::c_void,
//!     _cbdata:   *const libc::c_void,
//! ) -> i32 {
//!     // SAFETY: DS guarantees e_after is a valid entry pointer for this call.
//!     let entry = EntryRef::new(e_after);
//!     // … re-read config from `entry`, update global state …
//!     1  // non-zero = callback succeeded
//! }
//!
//! fn start(pb: &mut PblockRef) -> Result<(), PluginError> {
//!     let dn = pb.get_target_dn_string()
//!         .ok_or(PluginError::InvalidConfiguration)?;
//!     let c_dn = std::ffi::CString::new(dn).unwrap();
//!     unsafe {
//!         // SAFETY: c_dn is valid for this call; DS copies the string internally.
//!         ffi::slapi_config_register_callback(
//!             SLAPI_OPERATION_MODIFY,
//!             DSE_FLAG_POSTOP,  // fire after DS writes the change
//!             c_dn.as_ptr(),
//!             LDAP_SCOPE_BASE,  // only the exact config entry
//!             std::ptr::null(), // no extra filter
//!             Some(on_config_modify),
//!             std::ptr::null(), // no callback data
//!         );
//!     }
//!     Ok(())
//! }
//! ```
//!
//! [`prelude::DSE_FLAG_PREOP`] fires *before* DS writes the change (allowing rejection);
//! [`prelude::DSE_FLAG_POSTOP`] fires *after*.  `LDAP_SCOPE_BASE` restricts the watch
//! to the exact config entry; `LDAP_SCOPE_SUBTREE` covers child entries too.
//!
//! ---
//!
//! ## Time utilities
//!
//! | Function | Description |
//! |----------|-------------|
//! | [`time::utc_now_generalised`]`()` | Current UTC time as `"YYYYMMDDHHmmssZ"` |
//! | [`time::parse_generalised`]`(s)` | Parse `"YYYYMMDDHHmmssZ"` → `libc::time_t`; `None` on error |
//!
//! ---
//!
//! ## Error types
//!
//! | Type | Used for |
//! |------|----------|
//! | [`error::PluginError`] | Returned by hook methods and lifecycle methods |
//! | [`error::LDAPError`] | Returned by search/modify operations |
//! | [`error::RPluginError`] | Internal binding errors (e.g. unknown filter type) |
//!
//! Hook methods return `Result<(), PluginError>`.  The macro layer converts
//! `Err(_)` to `SLAPI_PLUGIN_FAILURE` (−1).  Use `pb.reject*()` helpers to
//! set a specific LDAP result code *and* return the error in one expression.
//!
//! ---
//!
//! ## Testing without a live DS
//!
//! Enable the `test_log_direct` feature to replace `slapi_log_error` calls
//! with `eprintln!`, letting unit tests capture log output without a running
//! Directory Server:
//!
//! ```toml
//! # In the plugin crate's Cargo.toml
//! [dev-dependencies]
//! slapi_r_plugin = { workspace = true, features = ["test_log_direct"] }
//! ```
//!
//! Keep business logic in plain free functions and test those directly.  Hook
//! functions that receive a live [`pblock::PblockRef`] cannot be driven without
//! a DS process.  The `ipa-slapi-range-check` crate has unit tests for its
//! overlap-detection logic as a reference.
//!
//! ---
//!
//! ## FFI declarations
//!
//! All `slapi_*` SLAPI API declarations live in [`ffi`].  Plugin crates import
//! them with `use slapi_r_plugin::ffi;` and call them as `ffi::slapi_xxx(…)`.
//! Non-SLAPI FFI (libldap, libc helpers, SSSD NSS) belongs in the plugin crate
//! itself, not here.
//!
//! ---
//!
//! ## Unsafe code conventions
//!
//! ### `// SAFETY:` comments are required on every `unsafe` block
//!
//! Every `unsafe { … }` block and every `unsafe fn` that dereferences raw
//! pointers or calls FFI **must** have a `// SAFETY:` comment that explains:
//!
//! * what invariant makes the operation sound (e.g. "DS guarantees this pointer
//!   is non-null and exclusively owned during this callback"), and
//! * the relevant lifetime guarantees (e.g. "valid for the duration of the
//!   SLAPI operation").
//!
//! ### No redundant `unsafe {}` block inside an `unsafe fn` body
//!
//! An `unsafe fn` body is already an unsafe context — the caller accepted the
//! unsafety contract when they called the function.  Adding a nested
//! `unsafe { … }` block inside the function body is redundant and misleading
//! (it implies extra hazard where there is none).  Place a single `// SAFETY:`
//! comment at the top of the function body and call FFI functions directly:
//!
//! ```rust,ignore
//! // ❌ Wrong — inner block is redundant and implies a second safety boundary.
//! pub unsafe fn do_something(ptr: *const c_void) -> i32 {
//!     unsafe { ffi::slapi_something(ptr) }
//! }
//!
//! // ✅ Correct — single SAFETY: at function entry, FFI called directly.
//! pub unsafe fn do_something(ptr: *const c_void) -> i32 {
//!     // SAFETY: caller guarantees `ptr` is a valid, non-null SLAPI object
//!     // pointer with lifetime tied to the current operation.
//!     ffi::slapi_something(ptr)
//! }
//! ```
//!
//! **Exception — closures**: closures are not `unsafe` by default, so calling
//! FFI inside a closure body always requires an explicit `unsafe { … }` block
//! even when the enclosing function is `unsafe fn`.  That inner block is not
//! redundant and should still carry its own `// SAFETY:` comment.
//!
//! ---
//!
//! ## Sub-plugin registration patterns
//!
//! ### Assert parent identity is non-null before use
//!
//! `plugin_id().raw_pid` is set by DS during `_plugin_init`.  Although DS
//! never passes a NULL identity in practice, add a `debug_assert!` to make
//! the assumption explicit:
//!
//! ```rust,ignore
//! let parent_id = plugin_id().raw_pid;
//! debug_assert!(!parent_id.is_null(), "plugin_id() is NULL during plugin_init");
//! ```
//!
//! ### Use `|=` (not `&&`) when accumulating registration results
//!
//! Sub-plugin registrations are independent — a failure in one does not prevent
//! the others from succeeding, and DS logs individual failures internally.
//! Use `rc |=` so that every registration is attempted, then check the
//! aggregate result once at the end:
//!
//! ```text
//! let mut rc = 0i32;
//! // |= (not &&) — attempt all registrations even if one fails.
//! rc |= unsafe { register_plugin_group(PluginType::PreOperation, ..., parent_id) };
//! rc |= unsafe { register_plugin_group(PluginType::PostOperation, ..., parent_id) };
//! if rc != 0 {
//!     return Err(PluginError::GenericFailure);
//! }
//! ```

#![deny(warnings)]
// #[macro_use]
// extern crate lazy_static;

#[macro_use]
pub mod macros;
pub mod backend;
pub mod ber;
pub mod charray;
mod constants;
pub mod dn;
pub mod entry;
pub mod error;
pub mod ffi;
pub mod filter;
pub mod ipa_config;
pub mod log;
pub mod modify;
pub mod pblock;
pub mod plugin;
pub mod search;
pub mod syntax_plugin;
pub mod task;
pub mod time;
pub mod value;

pub mod prelude {
    pub use crate::backend::{BackendRef, BackendRefTxn};
    pub use crate::ber::{BerValRef, OwnedBerVal};
    pub use crate::charray::Charray;
    pub use crate::constants::{
        FilterType, PluginFnType, PluginType, PluginVersion, DSE_FLAG_POSTOP, DSE_FLAG_PREOP,
        LDAP_CONFIDENTIALITY_REQUIRED, LDAP_CONSTRAINT_VIOLATION, LDAP_INSUFFICIENT_ACCESS,
        LDAP_INVALID_CREDENTIALS, LDAP_NO_SUCH_ATTRIBUTE, LDAP_NO_SUCH_OBJECT,
        LDAP_OPERATIONS_ERROR, LDAP_PROTOCOL_ERROR, LDAP_SCOPE_BASE, LDAP_SCOPE_SUBTREE,
        LDAP_SUCCESS, LDAP_UNWILLING_TO_PERFORM, SLAPI_ACL_ADD, SLAPI_ACL_READ, SLAPI_ACL_WRITE,
        SLAPI_OPERATION_BIND, SLAPI_OPERATION_DELETE, SLAPI_OPERATION_MODIFY,
        SLAPI_OPERATION_MODRDN, SLAPI_OPERATION_SEARCH, SLAPI_PLUGIN_EXTENDED_NOT_HANDLED,
        SLAPI_PLUGIN_EXTENDED_SENT_RESULT,
    };
    pub use crate::dn::{dn_is_root, Sdn, SdnRef};
    pub use crate::entry::{attr_types_equivalent, EntryRef, OwnedEntry, VirtualAttr};
    pub use crate::error::{DseCallbackStatus, LDAPError, PluginError, RPluginError};
    pub use crate::filter::{SlapiFilter, SlapiFilterRef};
    pub use crate::ipa_config::get_entry_attr;
    pub use crate::log::{log_error, ErrorLevel};
    pub use crate::modify::{
        BerValsIter, LdapModRef, LdapModsIter, ModType, Modify, SlapiMods, SmodRef,
    };
    pub use crate::pblock::{Pblock, PblockRef};
    pub use crate::plugin::{
        register_object_extension, register_plugin_ext, register_plugin_ext_group,
        register_plugin_group, register_supported_control, PluginIdRef, SlapiPlugin3,
    };
    #[allow(deprecated)]
    pub use crate::search::{search_get_entry, Search, SearchScope};
    pub use crate::syntax_plugin::{
        matchingrule_register, SlapiOrdMr, SlapiSubMr, SlapiSyntaxPlugin1,
    };
    pub use crate::task::{task_register_handler_fn, task_unregister_handler_fn, Task, TaskRef};
    pub use crate::time::{generalised_from, parse_generalised, utc_now_generalised};
    pub use crate::value::{Value, ValueArray, ValueArrayRef, ValueRef};
}
