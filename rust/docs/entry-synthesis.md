# Entry synthesis (`set_entry_from` in `backend.rs`)

This document walks through `backend::set_entry_from` step by step.  The
function is the central building block of the plugin: it takes one real LDAP
source entry, applies the format templates from the matching `SetConfig`, and
stores the resulting virtual entry in the map cache.

See [`cache.md`](cache.md) for the map API and [`format-language.md`](format-language.md)
for the template language.


## Inputs

```rust
pub fn set_entry_from(
    pb: &mut PblockRef,
    source: &EntryRef,
    config: &SetConfig,
    plugin_id: PluginIdRef,
)
```

- `pb` — the current operation's pblock.  Used when checking schema compliance
  (step 4).
- `source` — the real LDAP source entry (e.g.
  `uid=alice,cn=users,cn=accounts,dc=example,dc=com`).
- `config` — the parsed `SetConfig` describing which source subtree to monitor
  and how to synthesize the compat entry.  Contains format templates, container
  DN, NSS mode, etc.
- `plugin_id` — the plugin identity token passed to internal LDAP searches
  during format template expansion (e.g. for `%deref{...}` lookups).

The source entry's normalized DN (`source_ndn`) is computed once at the top:

```rust
let source_ndn = source.get_sdnref().to_dn_string();
```

This string serves as the _entry ID_ in the map.  On any failure the function
calls `map::unset_entry(&config.group, &config.set, &source_ndn)` to remove a
stale cached entry before returning.


## Step 1: Expand the RDN format template

```rust
let mut ctx = FormatCtx { entry: source, group: &config.group, set: &config.set, ... };
let rdn = match format_get_data(&mut ctx, &config.rdn_format) { ... };
```

`format_get_data` (from `format.rs`) expands the template string stored in
`config.rdn_format` (the `schema-compat-entry-rdn` attribute, e.g.
`"uid=%{uid}"`).  It returns `Some(String)` only when the expansion produces
exactly one value (single-valued attributes or literal text).  If the attribute
is absent or multi-valued, `None` is returned and synthesis is aborted.

The result must be non-empty and must contain `=` (i.e. it must be an `attr=value`
pair), or synthesis is aborted.  A typical result is `"uid=alice"`.


## Step 2: Build the synthesized entry's SDN

The RDN value may contain characters that LDAP DN syntax requires to be
escaped (commas, semicolons, etc.).  `hex_escape_rdn_value` applies
RFC 4514 minimal escaping to the value portion of the RDN string.

```rust
let hex_rdn = hex_escape_rdn_value(&rdn);
```

Only characters that MUST be escaped per RFC 4514 are escaped: NUL, `\`, `"`,
`+`, `,`, `;`, `<`, `>`, `=`, a leading `#`, and leading/trailing spaces.
Printable ASCII that is valid unescaped is left as-is so that
`slapi_sdn_get_dn()` returns a readable string (`uid=Alice Smith,...`) rather
than a fully hex-encoded one.

The escaped RDN is used to build the DN of the synthesized entry:

```rust
let srdn = ffi::slapi_rdn_new_dn(c_hex.as_ptr());
let container_dup = ffi::slapi_sdn_dup(container.as_ptr().cast());
let raw_sdn = ffi::slapi_sdn_add_rdn(container_dup, srdn);
// slapi_sdn_add_rdn borrows srdn; caller frees it.
ffi::slapi_rdn_free(&mut srdn_mut);
```

`slapi_sdn_dup` copies the container SDN so that `slapi_sdn_add_rdn` can take
ownership of the copy.  `slapi_sdn_add_rdn` borrows the `srdn` argument (it
does not take ownership) so `srdn` must be freed by the caller after the call,
which is done immediately on the next line.

The resulting `raw_sdn` becomes the DN of the new synthesized entry.  A bare
`Slapi_Entry` is allocated and the SDN is attached to it:

```rust
let entry = ffi::slapi_entry_alloc();
ffi::slapi_entry_set_sdn(entry, raw_sdn);
ffi::slapi_sdn_free(&mut raw_sdn);
```

DS copies the SDN into the entry, so `raw_sdn` is freed immediately after.


## Step 3: Expand attribute format templates

For each format string in `config.attribute_formats` (the
`schema-compat-entry-attribute` values, e.g.
`"uid=%{uid}"`, `"uidNumber=%{uidNumber}"`):

```rust
let expanded = format_get_data_set(&mut ctx2, fmt);
```

`format_get_data_set` returns all possible expansions (the Cartesian product
of any multi-valued attributes in the template).  Each expansion is a string
of the form `"attr=value"`.

The values are collected into a null-terminated `Slapi_Value*` array and
merged into the entry:

```rust
ffi::slapi_entry_merge_values_sv(raw_entry, c_attr.as_ptr(), c_vals.as_mut_ptr());
for val_ptr in &mut c_vals {
    ffi::slapi_value_free(&mut *val_ptr);
}
```

`slapi_entry_merge_values_sv` _copies_ the values into the entry.  The caller
is responsible for freeing each `Slapi_Value*` in the array after the call,
which is done in the loop above.  This matches the ownership contract
documented in the SLAPI header.


## Step 4: RDN values and schema compliance

After all attributes are set, the entry must contain the attribute that
corresponds to its RDN (e.g. a `uid=alice` RDN requires a `uid: alice`
attribute value).  SLAPI provides a test and a fixer:

```rust
if ffi::slapi_entry_rdn_values_present(raw_entry) == 0 {
    ffi::slapi_entry_add_rdn_values(raw_entry);
}
```

Schema compliance is then checked:

```rust
if ffi::slapi_entry_schema_check(pb.as_mut_ptr(), raw_entry) != 0 {
    ffi::slapi_entry_add_string(raw_entry, c"objectClass".as_ptr(), c"extensibleObject".as_ptr());
}
```

If the synthesized entry violates the schema (e.g. a mandatory attribute is
missing), `extensibleObject` is added to the `objectClass` attribute.
`extensibleObject` is defined in RFC 4512 as allowing any attribute, so it
acts as a catch-all that makes the entry schema-valid.


## Step 5: LDIF round-trip

The entry is serialized to LDIF and parsed back:

```rust
let ldif_ptr = ffi::slapi_entry2str(raw_entry, &mut len);
ffi::slapi_entry_free(raw_entry);  // free the pre-round-trip entry

let rebuilt = ffi::slapi_str2entry(
    ldif_ptr,
    STR2ENTRY_REMOVEDUPVALS        // 0x01 — remove duplicate values
        | STR2ENTRY_ADDRDNVALS     // 0x02 — ensure RDN attributes are present
        | STR2ENTRY_EXPAND_OBJECTCLASSES  // 0x40 — fill in inherited object classes
        | STR2ENTRY_NOT_WELL_FORMED_LDIF, // 0x80 — tolerate minor LDIF issues
);
ffi::slapi_ch_free(&mut ldif_void);
```

This round-trip serves three purposes:

1. **Deduplication** (`REMOVEDUPVALS`) — multiple template expansions might
   produce the same attribute value.
2. **Object-class inheritance** (`EXPAND_OBJECTCLASSES`) — DS fills in the
   implied superclasses (e.g. `top` for `posixAccount`).
3. **RDN attribute** (`ADDRDNVALS`) — ensures the RDN attribute value is in
   the entry after schema expansion possibly reorganizes it.

`slapi_entry2str` returns a heap-allocated LDIF string that must be freed with
`slapi_ch_free` (cast to `*mut *mut c_void`).  This is done after
`slapi_str2entry` parses the string.


## Step 6: Compute the nrdn and entry NDN

After the round-trip, the canonical forms of the nrdn and NDN are extracted
from the rebuilt entry:

```rust
let final_sdn = ffi::slapi_entry_get_sdn(final_entry);
let srdn = ffi::slapi_rdn_new_sdn(final_sdn);
let nrdn_cptr = ffi::slapi_rdn_get_nrdn(srdn);
let nrdn = CStr::from_ptr(nrdn_cptr).to_str().ok().map(str::to_owned);
ffi::slapi_rdn_free(&mut srdn);

let dn_cptr = ffi::slapi_sdn_get_ndn(final_sdn);
let entry_ndn = CStr::from_ptr(dn_cptr).to_str().ok().map(str::to_owned);
```

The _nrdn_ (normalized RDN) is the lowercase form of the RDN attribute-value
pair: `uid=alice`.  It becomes the map key stored in `key_trees[0]`.

The _entry NDN_ (normalized DN) is the full lowercase DN of the synthesized
entry: `uid=alice,cn=users,cn=compat,dc=example,dc=com`.  It becomes the map
value (returned by `match_key`) and is the ID used when the plugin later needs
to remove the entry by its own DN.

Both must be non-empty for synthesis to succeed; if either is missing, the
entry is removed from the cache and the function returns.


## Step 7: Store in the cache

```rust
let synth = Box::new(SynthEntry {
    raw_entry: final_entry,
    source_ndn: source_ndn.clone(),
    is_nss: false,
});

map::set_entry(
    &config.group,
    &config.set,
    &source_ndn,             // entry ID (source DN)
    vec![nrdn.into_bytes()], // keys (nrdn)
    vec![entry_ndn.into_bytes()], // values (synthesized NDN)
    Some(synth),             // backend_data
);
```

`map::set_entry` acquires the write lock, removes any old key-tree entries for
this ID, inserts the new key-tree entries, and stores the `MapEntry`.  The
`SynthEntry`'s `raw_entry` pointer is now owned by the cache.


## Failure path

Any step that fails calls:

```rust
map::unset_entry(&config.group, &config.set, &source_ndn);
return;
```

This ensures the cache never contains a stale entry from a previous successful
synthesis when the current synthesis fails.  For example, if a source entry's
`uid` attribute is removed, the template expansion fails and the compat entry
is removed from the cache, making it invisible to future searches.


## NSS-synthesized entries

The NSS fallback in `handle_pre_search` synthesizes entries by a slightly
different path: it calls `nss::lookup_user` / `nss::lookup_group`, which
returns a raw `Slapi_Entry*` constructed from `getpwnam_r` / `getgrnam_r`
output without going through format templates.  The resulting `SynthEntry` has
`is_nss: true`.

These NSS entries are cached in the same map but evicted selectively: a bind
failure (PAM returning `LDAP_NO_SUCH_OBJECT`) triggers `map::unset_entry` for
the specific entry.  They are not removed by `populate_set` re-runs (which only
add or update entries derived from the LDAP source tree).
