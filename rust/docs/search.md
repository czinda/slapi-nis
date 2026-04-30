# Search handling (`handle_pre_search` in `backend.rs`)

This document explains how LDAP searches against the compat tree are handled
by the `pre_search` hook.

See [`cache.md`](cache.md) for the cache layout and [`entry-synthesis.md`](entry-synthesis.md)
for how entries are built.


## Overview

`handle_pre_search` is called for every external LDAP search request before
the normal backend runs.  It:

1. Determines whether the search target is within a compat namespace.
2. Sends matching virtual entries from the cache to the client.
3. For compat-owned targets, sends the final LDAP result code itself and
   returns `Err(PluginError::GenericFailure)` to suppress the real backend.
4. For searches that extend above the compat namespace (e.g. a subtree search
   from the DIT root), it injects matching entries but returns `Ok(())` so the
   real backend also runs for its own entries.

Internal operations (`pb.is_internal_operation()`) are skipped entirely.


## Filter extraction: `extract_equality`

Before iterating the cache, the plugin tries to extract a single equality
assertion from the LDAP filter that can be used as a direct map key lookup.

```rust
unsafe fn extract_equality(filter: *mut libc::c_void) -> Option<(String, String)>
```

The function walks the filter tree recursively:

- On an `LDAP_FILTER_EQUALITY` (BER tag `0xa3`) node, it calls
  `slapi_filter_get_ava` to extract the attribute type and value, converts
  both to lowercase, and returns them.
- On an `LDAP_FILTER_AND` (BER tag `0xa0`) node, it walks all sub-filters and
  returns the first equality assertion that is not `objectclass`.
- On `LDAP_FILTER_OR` (BER tag `0xa1`) or any other node type, it returns
  `None`.

### Why objectClass is skipped in AND filters

RFC 2307 NSS daemons (SSSD, nss_ldap) typically send filters like:

```
(&(objectClass=posixAccount)(uid=alice))
```

If the function returned `objectclass=posixaccount` as the equality assertion,
it would form the key candidate `objectclass=posixaccount`.  That string is
never stored as a map nrdn (the nrdn is always `uid=alice`, `cn=wheel`, etc.),
so the `key_trees[0]` lookup would always miss and the fast path would never
fire.  The fix is to skip any equality assertion on `objectclass` when walking
AND sub-filters, preferring the identifying attribute (`uid`, `cn`, etc.).

If the AND filter contains _only_ objectClass equalities, `None` is returned
and the caller falls through to the full scan.


## Fast path: O(1) key-tree lookup

When `extract_equality` succeeds:

```rust
let nrdn_candidate = format!("{}={}", attr_lc, val);
let lookup = map::with_entry_by_key0(
    &config.group, &config.set, nrdn_candidate.as_bytes(),
    |bd| { ... }
);
```

`map::with_entry_by_key0` looks up `nrdn_candidate` in `key_trees[0]` of the
named map (under the read lock).  If found, the closure receives the
`backend_data` of the matching entry.

Inside the closure (still under the read lock), the plugin:

1. Downcasts `backend_data` to `&SynthEntry`.
2. Calls `slapi_sdn_compare` to check whether the entry DN exactly matches the
   search target (for `matched_exact` tracking).
3. Calls `slapi_sdn_scope_test` to check whether the entry falls within the
   search scope.
4. If in scope, calls `slapi_entry_dup` to obtain an owned copy of the
   `Slapi_Entry*`.  The copy is made inside the closure so the read lock can
   be released while the filter test and send happen outside.
5. Returns a tuple `(entry_copy, is_exact, in_scope, ndn_for_closest)`.

After the closure returns (read lock released):

- If the entry copy is non-null and in scope, `slapi_filter_test` is called
  against the client's full filter.  This validates the result (equality on a
  non-RDN attribute would produce a false positive nrdn candidate, e.g.
  `uidnumber=1000` would form key `uidnumber=1000` which might not be in the
  map but if it were it would then be validated by the filter test).
- If the filter test passes, `slapi_send_ldap_search_entry` sends the entry.

`fast_path_taken` is set to `true` when the key was found in the map (even if
it was out of scope or failed the filter test).  When `fast_path_taken` is
true, the slow-path scan is skipped.


## `eq_key_absent` optimisation

```rust
match lookup {
    None => { eq_key_absent = true; }
    ...
}
```

When the key lookup returns `None`, the key is **definitively absent** from
`key_trees[0]`.  For NSS-backed maps, this means the entry was not cached from
LDAP.  In that case the NSS fallback will handle the miss, so the O(N) full
scan would produce nothing useful and is skipped:

```rust
if !fast_path_taken && !(eq_key_absent && config.nsswitch != NsswitchMode::None) {
    map::for_each_entry(...);
}
```

For non-NSS maps, `eq_key_absent` only prevents the scan when the key would
unambiguously match key-index-0 — but the filter might match on a non-key
attribute, so the slow scan is still needed.


## Slow path: full entry scan

When the fast path does not apply (no usable equality assertion, OR filter,
non-NSS miss, etc.), the plugin iterates all cached entries:

```rust
map::for_each_entry(&config.group, &config.set, |_id, bd| {
    let Some(synth) = bd.and_then(|b| b.downcast_ref::<SynthEntry>()) else {
        return true; // skip entries with no backend_data
    };
    let raw_e = synth.raw_entry();
    let entry_sdn = ffi::slapi_entry_get_sdn(raw_e);

    // Exact-match check.
    if slapi_sdn_compare(entry_sdn, target_ptr) == 0 { matched_exact = true; }

    // Scope test.
    if slapi_sdn_scope_test(entry_sdn, target_ptr, scope_i32) == 0 {
        // Update closest_match if target is below this entry.
        return true;
    }

    // Clone before filter test (slapi_filter_test may cache vattrs).
    let entry_copy = slapi_entry_dup(raw_e.cast_const());
    if slapi_filter_test(pb, entry_copy, filter_raw, check_access) == 0 {
        slapi_send_ldap_search_entry(pb, entry_copy, ...);
    }
    slapi_entry_free(entry_copy);
    true
});
```

**Why clone before `slapi_filter_test`:** `slapi_filter_test` is not guaranteed
to be read-only; it may cache resolved virtual attribute values into the entry
struct.  If multiple reader threads share the same `SynthEntry::raw_entry`
pointer and one thread calls `slapi_filter_test` on it, the result would be a
data race.  Cloning with `slapi_entry_dup` (inside the read lock, before the
scan loop body) creates a thread-private copy that is safe to pass to
`slapi_filter_test`.

The `for_each_entry` closure runs while the map read lock is held.  Calling
`slapi_entry_dup` inside the closure is safe because `slapi_entry_dup` is a
read-only SLAPI call.  `slapi_filter_test` and `slapi_send_ldap_search_entry`
happen after the lock is released (via the entry copy).

Actually in the code, `slapi_entry_dup` and the filter test both happen inside
the `for_each_entry` closure (under the read lock).  This is the existing
behaviour from the C plugin; the key invariant is that `slapi_filter_test` is
called on an entry _copy_, not on the shared `raw_entry` pointer.


## Scope and base checking

The plugin tracks two booleans:

- `owned_target` — true when the search target DN is within (or equal to) the
  group DN of any config entry.  When true, the plugin sends the final LDAP
  result itself.
- `matched_exact` — true when the target DN was found as the exact DN of the
  group container, a virtual container entry, or any synthesized entry.

For each config entry, the plugin also sends virtual "structural" entries for
the group DN (e.g. `cn=compat,...`) and the container DN (e.g.
`cn=users,cn=compat,...`) when they fall within the search scope.  These are
built by `build_group_entry` and `build_container_entry`, which create minimal
`extensibleObject` entries with RDN attributes.

`closest_match` tracks the deepest ancestor DN found for reporting in the
`LDAP_NO_SUCH_OBJECT` matched-DN field.


## NSS fallback

When no cached entry was sent for a set that has `nsswitch != NsswitchMode::None`,
the plugin checks the filter for an NSS-actionable equality assertion:

```rust
unsafe fn extract_nss_target(filter: *mut libc::c_void, mode: NsswitchMode) -> Option<NssTarget>
```

This function recognizes:

| Mode | Attribute | Produces |
|---|---|---|
| `User` | `uid` | `NssTarget::UserByName(name)` |
| `User` | `uidNumber` | `NssTarget::UserByUid(uid)` |
| `Group` | `cn` | `NssTarget::GroupByName(name)` |
| `Group` | `gidNumber` | `NssTarget::GroupByGid(gid)` |

`extract_nss_target` descends into AND and OR sub-filters (unlike
`extract_equality` which stops at OR), because NSS lookups by a single
attribute are always unambiguous.

When a target is found:

1. `nss::lookup_user` or `nss::lookup_group` is called with the extracted
   name/id.  These call `getpwnam_r` / `getpwuid_r` / `getgrnam_r` /
   `getgrgid_r` via libc and build a `Slapi_Entry*` from the result.
2. The original entry is sent to the client immediately.
3. A duplicate (`slapi_entry_dup`) is inserted into the map cache as a
   `SynthEntry` with `is_nss: true`, so subsequent searches for the same
   user/group hit the cache instead of going back to NSS.
4. The original entry is freed.


## Final result

After all config entries are processed:

```rust
if owned_target {
    if matched_exact || n_sent > 0 { closest_match = None; }
    let result_code = if matched_exact || n_sent > 0 { LDAP_SUCCESS } else { LDAP_NO_SUCH_OBJECT };
    send_ldap_result(pb, result_code, matched_ptr, ...);
    return Err(PluginError::GenericFailure);
}
Ok(())
```

The plugin uses the internal `send_ldap_result` (not `slapi_send_ldap_result`)
because the public API stores the result and relies on the backend to flush it.
Since the plugin returns an error to suppress the backend, the stored result
would never be flushed.  The internal function sends directly to the wire.
