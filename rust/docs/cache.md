# Cache: the in-memory map (`map.rs`)

The `map` module is the global in-memory store for all synthesized virtual
entries.  It is the Rust replacement for the `tsearch`-based binary trees in
`map.c`.

See [`entry-synthesis.md`](entry-synthesis.md) for how entries are inserted
and [`search.md`](search.md) for how they are queried during searches.


## Structure hierarchy

```
MapData                                      (global singleton)
  domains: HashMap<String, HashMap<String, MapState>>
                   ^domain  ^map_name
                                MapState
                                  secure: bool
                                  entries: HashMap<String, MapEntry>
                                                   ^entry-id
                                  key_trees: Vec<HashMap<MapBytes, String>>
                                                          ^nrdn     ^entry-id
                                  backend_data: Option<Box<dyn Any>>
                                  MapEntry
                                    keys: Vec<MapBytes>
                                    values: Vec<MapBytes>
                                    backend_data: Option<Box<dyn Any>>
```

### `MapData`

The root of the cache, held in the `MAP` global:

```rust
static MAP: OnceLock<RwLock<MapData>> = OnceLock::new();
```

`MapData::domains` maps a domain name string (in the schema-compat context this
is the normalized group DN, e.g. `cn=compat,dc=example,dc=com`) to a set of
named maps.

### `MapState`

One `MapState` per `(domain, map_name)` pair.  In schema-compat terms, the
map name is the container RDN within the group (`cn=users`, `cn=groups`, etc.)
or an empty string for the default set.

Fields:

- `secure` — whether the map is marked as requiring a secure connection.
  Controlled by the `schema-compat-check-access` config attribute.
- `entries` — the primary store: `id → MapEntry`.  The entry ID (`id`) is the
  normalized source DN, e.g. `uid=alice,cn=users,cn=accounts,dc=example,dc=com`.
- `key_trees` — secondary indexes described below.
- `backend_data` — map-level opaque data (unused in schema-compat; available
  for extension).

### `MapEntry`

Holds the raw key/value bytes for one synthesized entry plus optional
plugin-specific state:

- `keys: Vec<MapBytes>` — one or more lookup keys (nrdn strings as bytes),
  e.g. `[b"uid=alice"]`.
- `values: Vec<MapBytes>` — the corresponding NDN of the synthesized entry,
  e.g. `[b"uid=alice,cn=users,cn=compat,dc=example,dc=com"]`.
- `backend_data: Option<Box<dyn Any + Send + Sync>>` — for schema-compat this
  holds a `Box<SynthEntry>` containing the raw `Slapi_Entry*`.

The value for key at index `i` is `values[i % values.len()]`, matching the C
plugin's `key_index % n_values` pattern for multi-key entries.


## Primary key: the entry ID

The map is keyed on the _source_ entry's normalized DN (`source_ndn`), not the
synthesized entry's DN.  This means:

- When a source entry at `uid=alice,cn=accounts,...` is modified, the plugin
  looks it up in the cache by that exact normalized DN and replaces the stored
  `SynthEntry`.
- When the source entry is deleted, the same key is used to remove it.

The entry ID string is produced by `entry.get_sdnref().to_dn_string()` on the
source `EntryRef`, which calls `slapi_sdn_get_dn` internally.


## Secondary index: `key_trees`

`key_trees` is a `Vec<HashMap<MapBytes, String>>`.  Index `i` maps nrdn bytes
at position `i` to the entry ID.

In schema-compat, every entry has exactly one key (the nrdn of the synthesized
entry, e.g. `uid=alice`), so `key_trees` always has exactly one element:
`key_trees[0]`.

`key_trees[0]` maps `b"uid=alice"` to the entry ID
`uid=alice,cn=accounts,dc=example,dc=com`.  This lets `handle_pre_search` do
an O(1) lookup when the LDAP filter contains an equality assertion on the RDN
attribute (the fast path in `search.md`).

The vector grows monotonically (never shrinks) to accommodate entries with more
keys than any previously seen — matching the C plugin's high-water-mark
behaviour.  When `set_entry` is called with `n` keys and `key_trees.len() < n`,
new `HashMap` slots are pushed onto the vector.


## The `SynthEntry` backend-data type

`SynthEntry` (defined in `backend.rs`) is the concrete type stored as
`MapEntry::backend_data` for schema-compat entries:

```rust
pub struct SynthEntry {
    raw_entry: *mut libc::c_void,   // owned Slapi_Entry*
    pub source_ndn: String,         // normalized DN of the source entry
    pub is_nss: bool,               // true if synthesized from NSS, not LDAP
}
```

`raw_entry` is a raw pointer to a `Slapi_Entry` allocated by SLAPI.  Ownership
belongs to `SynthEntry`; the `Drop` implementation calls `slapi_entry_free`.

`is_nss` distinguishes NSS-synthesized entries from LDAP-source entries.  The
`pre_bind` hook uses this flag to decide whether to forward bind requests to PAM.


## Thread-safety and the `unsafe impl`

All public functions in `map.rs` route through either `with_map` (read lock)
or `with_map_mut` (write lock):

```rust
fn with_map<F, R>(f: F) -> R  { MAP.get()...read()...f(&guard) }
fn with_map_mut<F, R>(f: F) -> R { MAP.get()...write()...f(&mut guard) }
```

The closures passed to these functions run while holding the lock.  The safety
invariant that makes this sound: `with_entry_by_key0` and `for_each_entry` may
expose `&(dyn Any + Send + Sync)` references (which downcast to `&SynthEntry`)
to callers, but those callers must not attempt to acquire the write lock while
the read lock is held on the same thread (that would deadlock).

The deliberate `unsafe` is the `SynthEntry` bounds:

```rust
unsafe impl Send for SynthEntry {}
unsafe impl Sync for SynthEntry {}
```

`raw_entry` is a `*mut c_void` (not `Send` by default).  The `Sync` impl is
safe because:

1. Multiple reader threads may simultaneously read `raw_entry` (e.g. to send
   the entry to different LDAP clients), but only via `slapi_entry_dup` — they
   obtain an owned copy before doing anything that mutates DS state.
2. Writes to `raw_entry` happen only while the write lock is held, ensuring
   no concurrent readers see a partially-updated pointer.

Callers of `with_entry_by_key0` and `for_each_entry` must call
`slapi_entry_dup` before calling any SLAPI function that may cache virtual
attributes into the entry (such as `slapi_filter_test`), because
`slapi_filter_test` is not guaranteed to be read-only.

See the comment block at the top of `backend.rs` for the full rationale.


## Write-preference and NSS warm-up pressure

Linux pthreads `RwLock` is write-preferring: a new reader that arrives while a
writer is waiting will be blocked even if other readers currently hold the lock.

The NSS fallback path in `handle_pre_search` acquires the **write lock** each
time it caches a new NSS entry (`map::set_entry`).  Under sustained concurrent
load from many client threads issuing simultaneous NSS-style queries for
uncached entries, this creates write pressure that momentarily starves reader
threads.

The warm-up path (`populate_set`) during plugin startup also holds the write
lock for each entry insertion.  For large deployments, startup warm-up may
block reader threads for several seconds.

This is a known trade-off in the C plugin and is preserved in the Rust port.


## Public API summary

| Function | Lock | Description |
|---|---|---|
| `init()` | none | Initialise the singleton (idempotent) |
| `supports_domain(domain)` | read | True if domain is known |
| `supports_map(domain, map)` | read | `(supported, secure)` for a map |
| `check_entry(domain, map, id)` | read | True if entry ID exists |
| `match_key(domain, map, key)` | read | O(1) lookup by key-index-0 |
| `foreach_entry_id(domain, map, id, f)` | read | Iterate key/value pairs for one entry |
| `foreach_domain(f)` | read | Iterate domain names |
| `foreach_map(domain, f)` | read | Iterate maps in a domain |
| `with_entry_by_key0(domain, map, key, f)` | read | Call `f(backend_data)` for the matching entry |
| `for_each_entry(domain, map, f)` | read | Iterate all entries in a map |
| `map_size(domain, map)` | read | Entry count |
| `set_map(domain, map, secure, bd)` | write | Create or update a map record |
| `clear_map(domain, map)` | write | Remove all entries, keep map record |
| `unset_map(domain, map)` | write | Remove map record and its entries |
| `set_entry(domain, map, id, keys, values, bd)` | write | Insert or replace an entry |
| `unset_entry(domain, map, id)` | write | Remove an entry |
