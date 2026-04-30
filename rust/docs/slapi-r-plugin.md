# Developer guide: `slapi-r-plugin` crate

`slapi-r-plugin` provides safe Rust wrappers over the 389-ds SLAPI (Server
Plugin Application Interface) C API.  Plugin crates depend on it and never
touch raw SLAPI symbols directly.

## Why the crate exists

SLAPI is a C API in which almost every value is typed as `*mut c_void`.
Ownership rules — which caller frees which pointer, which pointers are borrowed
from DS and must not be freed — are expressed only in prose documentation.

The wrapper crate encodes those rules in Rust's type system:

- **`EntryRef`** (borrowed): DS owns the `Slapi_Entry*`.  Rust code must not
  free it.  Valid only for the duration of the hook invocation or search callback.
- **`OwnedEntry`** (owned): Rust owns the `Slapi_Entry*`, obtained from
  `slapi_entry_dup` or `slapi_search_internal_get_entry`.  Freed via
  `slapi_entry_free` on drop.
- **`Sdn`** (owned): wraps `Slapi_DN*` created by `slapi_sdn_new_dn_byval`.
  Freed via `slapi_sdn_free` on drop.  `Sdn` is `Send` (safe to move between
  threads).
- **`SdnRef`** (borrowed): DS-owned `Slapi_DN*`.  Valid for the hook invocation
  or for the server's lifetime (backend suffix SDNs).
- **`SlapiFilter`** (owned): wraps a compiled `Slapi_Filter*` from
  `slapi_str2filter`.  Freed recursively via `slapi_filter_free` on drop.
- **`SlapiFilterRef<'a>`** (borrowed): DS-owned filter from the pblock.
- **`PblockRef`**: a reference to the operation pblock.  Exposes getters and
  setters for pblock slots using their documented types.
- **`Search`**: builder pattern for internal LDAP searches.  The closure-based
  API (`for_each`, `collect`, `find_first`) is preferred over the older
  raw-callback API (`new_map_entry` + `execute`).
- **`PluginIdRef`**: the plugin identity token needed for all internal DS
  operations.  `Copy`; `Send` + `Sync`.

## Key types in detail

### `EntryRef` and `OwnedEntry` (`entry.rs`)

`OwnedEntry` derefs to `EntryRef`, so attribute accessors and mutators are
available on both:

| Method | Returns | Notes |
|---|---|---|
| `get_sdnref()` | `SdnRef` | Borrowed SDN; valid for entry lifetime |
| `get_attr_charptr(attr)` | `Option<String>` | First value; frees the malloc'd copy internally |
| `get_attr_strings(attr)` | `Vec<String>` | All values; calls `slapi_entry_attr_get_charray` and frees the array |
| `get_attr_int(attr)` | `i32` | First value or 0 |
| `get_attr_ulong(attr)` | `u64` | First value or 0 |
| `get_attr_longlong(attr)` | `i64` | First value or 0 |
| `get_attr_bool(attr)` | `bool` | First value or false |
| `contains_attr(attr)` | `bool` | Attribute present with at least one value |
| `attr_has_value(attr, val)` | `bool` | Case-insensitive value match |
| `attr_numvalues(attr)` | `i32` | Number of values (0 if absent) |
| `has_objectclass(cls)` | `bool` | |
| `get_objectclasses()` | `Vec<String>` | |
| `get_vattr(attr)` | `Option<VirtualAttr>` | Virtual attribute; freed on drop |
| `get_password_ext()` | `Option<ValueArrayRef>` | Clear-text password stash |
| `dup()` | `OwnedEntry` | Deep copy; caller owns the result |
| `add_string(attr, val)` | `Result<(), PluginError>` | Adds a value; does not remove existing |
| `set_attr_charptr(attr, val)` | | Replaces all values |
| `replace_attr_values(attr, values)` | | DS takes ownership of `ValueArray` |
| `delete_attr(attr)` | `i32` | Returns 0 on success |

**Ownership contract for `get_attr_charptr`:** `slapi_entry_attr_get_charptr`
returns a `malloc`-allocated copy.  The wrapper immediately converts it to a
Rust `String` and calls `libc::free` on the raw pointer.  Callers never see
the raw pointer.

**Ownership contract for `get_attr_strings`:** `slapi_entry_attr_get_charray`
returns a NULL-terminated array of string pointers that are borrowed from the
entry's internal storage.  The array itself is `malloc`-allocated.  The
wrapper collects the strings into a `Vec<String>` and frees the array with
`slapi_ch_array_free`.

### `Sdn` and `SdnRef` (`dn.rs`)

```rust
let sdn = Sdn::try_from("cn=users,dc=example,dc=com")?;
// sdn is freed via slapi_sdn_free on drop
let ndn = sdn.to_ndn_string(); // lowercase normalized form
```

`Sdn::try_from(&str)` fails with `Err(())` if the string contains an interior
NUL byte.  `Sdn::from(&CStr)` never fails.

`Sdn::clone()` uses `slapi_sdn_dup` — a deep copy.  The original and the clone
are independent.

`SdnRef` methods:

| Method | Notes |
|---|---|
| `to_dn_string()` | Calls `slapi_sdn_get_dn`; non-normalised |
| `to_ndn_string()` | Calls `slapi_sdn_get_ndn`; lowercase normalised |
| `is_below_suffix(other)` | True if `other` is a suffix of `self` |
| `is_parent_of(child)` | True if `self` is the direct parent |
| `backend_suffix()` | Returns the backend that serves this DN |
| `as_ptr()` | Raw const pointer; valid for SDN lifetime |

### `PblockRef` (`pblock.rs`)

The pblock is 389-ds's per-operation parameter block.  The wrapper exposes
typed getters/setters for the most commonly used slots.  A sample of the API:

| Method | Pblock slot |
|---|---|
| `get_target_sdn()` | `SLAPI_TARGET_SDN` |
| `get_search_scope()` | `SLAPI_SEARCH_SCOPE` |
| `get_search_filter_raw()` | `SLAPI_SEARCH_FILTER` (raw pointer) |
| `get_search_attrs_raw()` | `SLAPI_SEARCH_ATTRS` |
| `get_search_attrsonly()` | `SLAPI_SEARCH_ATTRSONLY` |
| `get_post_op_entryref()` | `SLAPI_ENTRY_POST_OP` |
| `get_pre_op_entryref()` | `SLAPI_ENTRY_PRE_OP` |
| `get_op_add_entryref()` | `SLAPI_ADD_ENTRY` |
| `get_plugin_identity()` | `SLAPI_PLUGIN_IDENTITY` |
| `get_target_dn_string()` | `SLAPI_TARGET_DN` |
| `get_bind_credentials()` | `SLAPI_BIND_CREDENTIALS` |
| `is_internal_operation()` | Checks `SLAPI_IS_INTERNAL_OPERATION` |
| `set_result_code(code)` | `SLAPI_RESULT_CODE` |
| `reject_unwilling(msg)` | Sends `LDAP_UNWILLING_TO_PERFORM` result |

**Important pitfall (`plugin_id` in lifecycle hooks):** DS does not set
`SLAPI_PLUGIN_IDENTITY` on the pblock passed to `start` or `close`.  Calling
`pb.get_plugin_identity()` in those methods returns NULL, causing internal LDAP
operations to fail.  Always use the `plugin_id()` function generated by
`slapi_r_plugin_hooks!` instead.

### `Search` (`search.rs`)

```rust
// Iterate over all entries matching a filter:
Search::for_each(&base_sdn, SearchScope::Subtree, "(uid=*)", plugin_id, |entry| {
    // entry: &EntryRef, valid only inside this closure
    process(entry);
})?;

// Collect entries into a Vec:
let entries: Vec<OwnedEntry> = Search::collect(&base, scope, filter, plugin_id)?;

// Find the first matching entry:
let maybe: Option<String> = Search::find_first(
    &base, SearchScope::Base, "(objectClass=*)", plugin_id,
    |e| e.get_attr_charptr("uidNumber"),
)?;

// Fetch one entry by exact DN:
let entry: OwnedEntry = Search::get_entry(&sdn, plugin_id)?;
```

The closure in `for_each` is called synchronously on the same thread.  It can
capture `&mut` bindings from the enclosing scope.  `collect` and `find_first`
use `RefCell` internally.

`SearchScope` values:

| Variant | LDAP scope |
|---|---|
| `SearchScope::Base` | base (0) |
| `SearchScope::Onelevel` | one-level (1) |
| `SearchScope::Subtree` | subtree (2) |

### `SlapiFilter` (`filter.rs`)

```rust
let filter = SlapiFilter::compile("(objectClass=posixAccount)")
    .ok_or(PluginError::InvalidFilter)?;

if filter.test(pb, &entry) {
    // entry matches
}
```

`SlapiFilter` is `Send + Sync` so it can be stored inside `Arc<RwLock<_>>`
plugin configuration (as `SetConfig::compiled_entry_filter` does).  The
compiled filter is freed recursively on drop via `slapi_filter_free(f, 1)`.

`SlapiFilterRef<'a>` is the borrowed variant, obtained from pblock getters.
Its `test` method has an extra `verify_access: bool` parameter.


## FFI layer (`ffi.rs`)

All SLAPI symbols are declared as `pub unsafe extern "C"` in `ffi.rs`.  The
file contains no logic — only declarations.  Plugin crates import from here
instead of declaring their own `extern "C"` blocks, ensuring consistency.

Symbols are organized into sections:

- Memory allocation: `slapi_ch_malloc`, `slapi_ch_free`, `slapi_ch_strdup`, `slapi_ch_array_free`
- Entry getters: `slapi_entry_attr_get_charptr`, `slapi_entry_attr_get_charray`, etc.
- Entry setters: `slapi_entry_attr_set_charptr`, `slapi_entry_attr_replace_sv`, etc.
- Entry lifecycle: `slapi_entry_alloc`, `slapi_entry_free`, `slapi_entry_dup`, `slapi_entry2str`, `slapi_str2entry`
- SDN operations: `slapi_sdn_new_dn_byval`, `slapi_sdn_free`, `slapi_sdn_dup`, `slapi_sdn_get_ndn`, `slapi_sdn_compare`, `slapi_sdn_issuffix`
- RDN operations: `slapi_rdn_new_dn`, `slapi_rdn_new_sdn`, `slapi_rdn_get_nrdn`, `slapi_rdn_free`
- Filter operations: `slapi_filter_get_choice`, `slapi_filter_get_ava`, `slapi_filter_list_first`, `slapi_filter_list_next`, `slapi_filter_test`
- Search: `slapi_search_internal_get_entry`, `slapi_search_internal_set_pb_ext`, `slapi_search_internal_callback_pb`
- Value operations: `slapi_value_new_string`, `slapi_value_free`, `slapi_entry_merge_values_sv`
- Logging: `slapi_log_error`
- Result sending: `slapi_send_ldap_search_entry`, `slapi_send_ldap_result`, `send_ldap_result`


## Logging macros (`macros.rs`)

Three macros are provided for writing to the 389-ds error log:

```rust
// Use file!():line!() as the subsystem label:
log_error!(ErrorLevel::Notice, "plugin started, {} entries cached", n);

// Use a caller-supplied function name:
log_error_fn!(ErrorLevel::Error, "set_entry_from", "synthesis failed for {}", dn);

// Low-level primitive with an explicit source string:
log_error_ext!(ErrorLevel::Warning, my_source_str, "value {} rejected", v);
```

`ErrorLevel` maps to SLAPI log levels:

| Variant | SLAPI level |
|---|---|
| `ErrorLevel::Fatal` | `SLAPI_LOG_FATAL` |
| `ErrorLevel::Error` | `SLAPI_LOG_ERR` |
| `ErrorLevel::Warning` | `SLAPI_LOG_WARNING` |
| `ErrorLevel::Notice` | `SLAPI_LOG_INFO` |
| `ErrorLevel::Plugin` | `SLAPI_LOG_PLUGIN` |

When compiled with the `test_log_direct` feature (used in unit tests where no
DS process is running), `log_error_ext!` writes to `stderr` via `eprintln!`
instead of calling `slapi_log_error`.


## Plugin registration: `slapi_r_plugin_hooks!` macro

The macro generates all DS entry-point symbols from a single trait
implementation.  In `schema-compat`'s `lib.rs`:

```rust
slapi_r_plugin_hooks!(sch_compat, SchemaCompatPlugin);

#[no_mangle]
pub extern "C" fn schema_compat_plugin_init(raw_pb: *const libc::c_void) -> i32 {
    sch_compat_plugin_init(raw_pb)
}
```

The macro generates:

- `static mut sch_compat_PLUGINID: *const c_void` — written once during init.
- `pub(crate) fn plugin_id() -> PluginIdRef` — safe read accessor.
- `extern "C" fn sch_compat_plugin_init` — primary DS entry point; calls
  `SchemaCompatPlugin::plugin_init`.
- Lifecycle trampolines: `sch_compat_plugin_start`, `sch_compat_plugin_close`.
- Hook trampolines for every hook where `has_*()` returns `true`.
- Sub-plugin inits for hook families that require separate DS sub-plugins
  (internal preop, postop, betxn variants).

The `SlapiPlugin3` trait has `has_*()` guard methods (all returning `false` by
default) and corresponding hook methods.  A plugin only needs to override the
guards and handlers for the hooks it actually uses.


## Adding a new SLAPI wrapper

1. Find the SLAPI function in the 389-ds header (`slapi-plugin.h`).
2. Add a declaration to `ffi.rs` under the appropriate section comment.
   Follow the existing pattern: `pub fn slapi_foo(...) -> ...;` inside the
   `extern "C"` block.
3. If the function has a non-trivial ownership contract, add a safe wrapper
   in the appropriate module (`entry.rs`, `dn.rs`, etc.) that:
   - Takes typed Rust parameters instead of raw pointers.
   - Documents the ownership contract in a `// SAFETY:` comment.
   - Calls the FFI function inside an `unsafe` block.
   - Frees any intermediate allocations before returning.
4. If the function is used directly in an `unsafe` block elsewhere (as some
   synthesis-path functions are), add a comment in that block explaining why
   the call is safe.
5. Add the new public item to `src/lib.rs`'s `pub use` re-exports if it
   belongs in the prelude.
