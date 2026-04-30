# Architecture: schema-compat Rust plugin

## What the plugin does

The schema-compat plugin makes 389 Directory Server (389-ds) serve a
_virtual compatibility tree_: a read-only LDAP subtree whose entries do not
exist on disk.  Instead, they are synthesized on demand from real _source_
entries stored elsewhere in the same server.

A typical deployment uses this to keep RFC 2307 / POSIX attributes under a
`cn=compat,...` subtree in sync with IPA's richer source entries under
`cn=accounts,...`.  SSSD, `nss_ldap`, and similar tools look up user and
group information from the compat tree using simple attribute searches that
pre-date IPA's schema.

Key properties of the virtual tree:

- All synthesized entries are held **entirely in RAM** (`map` module).  No
  backend storage is touched for compat-tree searches.
- Entries are rebuilt from source entries using configurable format templates
  (`format` module).
- A configurable fallback to the system NSS resolver (`nss` module) lets the
  plugin synthesize entries for users and groups that exist only locally (e.g.
  system accounts).


## Two-crate design

The workspace contains two crates:

```
rust/
  crates/
    slapi-r-plugin/   -- safe Rust wrappers around the SLAPI C API
    schema-compat/    -- the plugin logic; compiled to libschema_compat.so
```

### `slapi-r-plugin`

389-ds exposes a C API called SLAPI (Server Plugin Application Interface).
Every SLAPI function deals in raw `*mut c_void` pointers, NULL-terminated
arrays, and heap memory whose ownership rules are only expressed in prose
documentation.

`slapi-r-plugin` encodes those ownership rules in Rust's type system:

- `EntryRef` / `OwnedEntry` express the borrow-vs-own distinction for
  `Slapi_Entry*`.
- `Sdn` (owned) / `SdnRef` (borrowed) wrap `Slapi_DN*` with automatic
  `slapi_sdn_free` on drop.
- `SlapiFilter` wraps a compiled `Slapi_Filter*` with automatic
  `slapi_filter_free` on drop.
- `Search` provides a safe closure-based interface over the internal search API.
- The `slapi_r_plugin_hooks!` macro generates all required `extern "C"`
  trampolines from a single Rust trait implementation.

The crate is intentionally general-purpose.  Any 389-ds plugin written in Rust
can depend on it.  `schema-compat` is its primary consumer today, but nothing
in the crate is specific to schema-compat.

### `schema-compat`

This crate contains the plugin logic.  It implements `SlapiPlugin3` on the
zero-sized `SchemaCompatPlugin` struct and registers:

- A `pre_search` hook (`handle_pre_search`) — serves all compat-tree queries.
- A `pre_bind` hook — intercepts bind requests for NSS-backed entries and
  delegates to PAM.
- Pre-write guards (`pre_add`, `pre_modify`, `pre_modrdn`, `pre_delete`) — reject
  writes that target the virtual tree.
- `betxn_post_*` hooks — update the in-memory cache when source entries change.

The crate is compiled as a `cdylib` (shared library).  389-ds loads it via
`dlopen` and calls the entry point `schema_compat_plugin_init`.

See [`slapi-r-plugin.md`](slapi-r-plugin.md) for the wrapper crate internals.


## Lifecycle phases

### Phase 1: Startup and priming

When 389-ds loads the plugin (during `dse.ldif` replay), `plugin_init` runs
first:

1. `map::init()` initialises the global `OnceLock<RwLock<MapData>>` cache.
2. A `PluginState` singleton is stored in a process-global `OnceLock<Arc<PluginState>>`.

Then, once the DS event loop is running, `start` runs:

1. The plugin reads its own DN from `SLAPI_TARGET_SDN` and stores it in
   `PluginState::plugin_base`.
2. A one-level search under the plugin DN with `CONFIG_FILTER` finds all
   schema-compat configuration entries (each describes one set of source entries
   and their mapping).
3. For each config entry, `backend::populate_set` is called: it searches the
   source subtree and calls `backend::set_entry_from` for every matching source
   entry, filling the cache.
4. If the source subtree was empty at startup time (the database has not been
   imported yet), a background thread is spawned.  The thread waits
   `SCAN_DELAY_SECS` (5 seconds) and then re-primes the cache.  The thread
   exits early if `PluginState::shutdown` is set.

### Phase 2: Steady-state reads

Every client LDAP search reaches `handle_pre_search` before the normal
database backend runs:

- If the search target is **outside** the compat tree, the hook returns
  `Ok(())` immediately (pass-through).
- If the target is **within** the compat tree, the hook walks the in-memory
  cache, sends matching entries directly to the client, sends a final
  `LDAP_SUCCESS` or `LDAP_NO_SUCH_OBJECT` result, and returns
  `Err(PluginError::GenericFailure)` to suppress the real backend.

See [`search.md`](search.md) for the fast path, the NSS fallback, and the
scope/base-checking logic.

### Phase 3: Write propagation

When a source entry is created, modified, renamed, or deleted, one of the
`betxn_post_*` hooks fires inside the LMDB transaction:

- `post_add_update` / `post_modify_update` / `post_modrdn_update` —
  re-synthesize the compat entry and update the map cache.
- `post_delete_update` — remove the compat entry from the cache.

Non-betxn `post_*` and `internal_post_*` variants are intentionally disabled.
Registering them alongside the `betxn_post_*` variants would create a second
`postoperation` sub-plugin in the dispatch chain, which conflicts with
`memberof` and other betxn-aware plugins.

Config changes (add/delete of a schema-compat config entry) are also handled
in the post-add / post-delete hooks, which re-read the config and re-prime the
affected set.


## Data-flow diagram

```
LDAP client
    |
    | LDAP SEARCH request
    v
389-ds front-end
    |
    | (pre_search hook — fires before backend)
    v
handle_pre_search()                          backend.rs
    |
    |-- extract_equality(filter) ---------> fast path
    |       |
    |       v
    |   map::with_entry_by_key0()           map.rs
    |       |
    |       v  (read lock held)
    |   HashMap<nrdn, MapEntry>
    |       |
    |       | (lock released, entry cloned)
    |       v
    |   slapi_filter_test()
    |       |
    |       v
    |   slapi_send_ldap_search_entry()
    |
    |-- (eq_key_absent + NSS config) -----> NSS fallback
    |       |
    |       v
    |   nss::lookup_user() / lookup_group() nss.rs
    |       |
    |       | POSIX getpwnam_r / getgrnam_r
    |       v
    |   libc (glibc NSS subsystem)
    |       |
    |       v
    |   build_user_entry() / build_group_entry()
    |       |
    |       v
    |   map::set_entry()   <-- cache the NSS result
    |       |
    |       v
    |   slapi_send_ldap_search_entry()
    |
    |-- (slow path) ----------------------> for_each_entry scan
    |       |
    |       v
    |   map::for_each_entry()
    |       |
    |       | (read lock held; entry duplicated before filter_test)
    |       v
    |   slapi_filter_test() + slapi_send_ldap_search_entry()
    |
    v
send_ldap_result(LDAP_SUCCESS / LDAP_NO_SUCH_OBJECT)
    |
    v
Err(PluginError::GenericFailure)  <-- suppresses real backend
```


## Where state lives

The plugin has no global mutable variables other than two singletons, both
protected by standard Rust synchronization primitives:

| Variable | Type | Contents |
|---|---|---|
| `STATE` | `OnceLock<Arc<PluginState>>` | Plugin config (`Vec<SetConfig>`), shutdown flag, priming thread handle |
| `MAP` | `OnceLock<RwLock<MapData>>` | All synthesized entries, keyed by `(domain, map_name, nrdn)` |

`PluginState::configs` is a `RwLock<Vec<SetConfig>>`.  The configs vector is
read on every search and write-updated only when the administrator changes a
schema-compat config entry.

The plugin identity opaque pointer (type `PluginIdRef`) is stored in a
`static mut *const c_void` named `sch_compat_PLUGINID`, generated by the
`slapi_r_plugin_hooks!` macro.  It is written once during `plugin_init` and
then read-only for the lifetime of the process.  The `plugin_id()` accessor
function generated by the macro provides a safe way to retrieve it.

See [`cache.md`](cache.md) for the structure of the map cache.
See [`entry-synthesis.md`](entry-synthesis.md) for how entries are built.
