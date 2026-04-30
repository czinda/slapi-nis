# Format template language (`format.rs`)

The format template language controls how source entry attributes are mapped
to synthesized compat entry attributes.  Templates are stored as strings in
`schema-compat-entry-rdn` and `schema-compat-entry-attribute` LDAP attributes
on the plugin's config entry.


## Syntax overview

A template string is scanned byte-by-byte.  Plain text is copied verbatim.
Special forms begin with `%`:

| Form | Meaning |
|---|---|
| `%%` | Literal `%` |
| `%{expr}` | Simple attribute expression (see below) |
| `%funcname{args}` | Function call with brace-delimited arguments |
| `%funcname(args)` | Function call with parenthesis-delimited arguments |

Arguments inside `{...}` or `(...)` are double-quote-delimited tokens
separated by commas and optional whitespace.  Quoted strings may contain `\"`
(escaped double-quote) and other `\X` sequences.  Nesting is supported:
`%merge{" ", "%{uid}", "%{cn}"}` — the inner `%{uid}` is expanded when the
outer `merge` function evaluates its second argument.

The closing delimiter is found by `format_find_closer`, which tracks nesting
depth and ignores `}` / `)` characters that appear inside double-quoted strings.


## Simple attribute expressions: `%{expr}`

The `expr` inside `%{...}` is an attribute name, optionally followed by
modifiers:

### Default / alternate value

| Syntax | Meaning |
|---|---|
| `%{attr}` | Value of `attr`; fails if absent |
| `%{attr:-default}` | Value of `attr`, or expand `default` if absent |
| `%{attr:default}` | Same as `:-` |
| `%{attr:+alternate}` | If `attr` is present, expand `alternate`; if absent, fail |

### Glob-based prefix/suffix trimming

| Syntax | Meaning |
|---|---|
| `%{attr#pattern}` | Strip shortest prefix of the value matching `pattern` |
| `%{attr##pattern}` | Strip longest prefix matching `pattern` |
| `%{attr%pattern}` | Strip shortest suffix matching `pattern` |
| `%{attr%%pattern}` | Strip longest suffix matching `pattern` |

`pattern` is a shell glob string passed to the POSIX `fnmatch(3)` function.
These modifiers mirror shell parameter expansion syntax (`${var#pat}`, etc.).

Trim modifiers and colon modifiers may be combined:
`%{attr#prefix:-default}` — strip the shortest prefix and use `default` if
the attribute is absent.  The trim is applied to each attribute value if the
attribute is multi-valued.

### Multi-valued attributes

When an attribute has multiple values, `%{attr}` produces a `Choice` segment
rather than a `Literal`.  `format_get_data` (used for the RDN template)
returns `None` for any template that contains a `Choice` — only single-valued
expansions are valid for the RDN.  `format_get_data_set` (used for attribute
templates) computes the Cartesian product of all `Choice` segments, producing
one result string per combination.


## Segment model

The internal representation breaks a template into a sequence of `Segment`
values:

```rust
enum Segment {
    Literal(String),   // fixed text or single-valued expansion
    Choice(Vec<String>), // multi-valued expansion (alternatives)
}
```

`segments_first` concatenates segments taking the first alternative of each
`Choice` — used by `format_get_data`.

`segments_all` computes the Cartesian product — used by `format_get_data_set`.


## `FormatCtx` fields

Every expansion call receives a `FormatCtx`:

```rust
pub struct FormatCtx<'a> {
    pub entry:             &'a EntryRef,        // source entry
    pub group:             &'a str,             // normalized group DN
    pub set:               &'a str,             // container name (or "")
    pub disallowed:        &'a str,             // C-escape chars to reject
    pub restrict_subtrees: &'a [Sdn],           // restrict deref targets
    pub ignore_subtrees:   &'a [Sdn],           // exclude deref targets
    pub plugin_id:         PluginIdRef,         // for internal searches
    pub bases:             &'a [Sdn],           // search bases for this set
}
```

`disallowed` is a string of C-style escape sequences (`\n`, `\t`, etc.).
Attribute values that contain any of the disallowed characters are silently
filtered out by `get_attr_filtered` before any expansion.

`restrict_subtrees` and `ignore_subtrees` limit which DNs `deref` and
`referred` functions will follow.  A DN is excluded if:

- `restrict_subtrees` is non-empty and the DN is not under any of them, OR
- the DN falls under any entry of `ignore_subtrees`.

`bases` is used by `referred` and `referred_r` to know which subtrees to
search when looking for entries that reference the current source entry.


## Built-in functions

### `%merge{"sep", "fmt1", "fmt2", ...}`

Expands each format argument and joins all resulting values with `sep`.
Returns a single `Literal`.  Fails if no values are produced.

Example: `%merge{" ", "%{givenName}", "%{sn}"}` → `"Alice Smith"`.

### `%first{"fmt", "default"}`

Expands `fmt`, sorts the results lexicographically, and returns the
lexicographically first one.  If `fmt` produces no values and a `default`
argument is given, `default` is expanded and returned.

### `%default{"expr1", "expr2", ...}`

Returns the expansion of the first expression that succeeds.  Useful for
providing a fallback chain.

### `%ifeq{"attr", "val_expr", "true_expr", "false_expr"}`

Compares the values of `attr` against the expansion of `val_expr`
(case-insensitively).  Expands `true_expr` if any match is found;
`false_expr` otherwise.

### `%match{"expr", "pattern"}`

Returns the single value from the expansion of `expr` that matches the shell
glob `pattern`.  Fails if zero or more than one value matches.

### `%mmatch{"expr", "pattern"}`

Multi-value variant of `%match`: returns all values from `expr` that match
`pattern` as a `Choice`.

### `%regmatch{"expr", "pattern"}` / `%regmatchi{...}`

Returns the single value from `expr` that matches the POSIX extended regex
`pattern`.  The `i` variant is case-insensitive.

### `%mregmatch{"expr", "pattern"}` / `%mregmatchi{...}`

Multi-value variant of `%regmatch`: returns all matching values as a `Choice`.

### `%regsub{"expr", "pattern", "template"}` / `%regsubi{...}`

Applies the POSIX extended regex `pattern` to each value from `expr` and
rewrites matching values using `template`.  The template uses `%0`..`%9` for
capture groups and `%%` for a literal `%`.  The `i` variant is
case-insensitive.  Returns the single rewritten value; fails if no value matches.

### `%mregsub{"expr", "pattern", "template"}` / `%mregsubi{...}`

Multi-value variant of `%regsub`: returns all rewritten values as a `Choice`.

### `%sort{"expr"}`

Expands `expr` and returns all values sorted lexicographically as a `Choice`.

### `%unique{"expr"}`

Expands `expr` and deduplicates the values (preserving order of first
occurrence).

### `%collect{"fmt1", "fmt2", ...}`

Expands each format argument and returns all resulting values as a `Choice`.
Unlike `%merge`, the values are not joined — they become separate attribute
values in the synthesized entry.

### `%link{"fmt1","def1","sep12","fmt2","def2","sep23",...,"fmtN","defN"}`

Pairwise zip of N value sequences.  For each index `i`, the result at
position `i` is `seq1[i] + sep12 + seq2[i] + sep23 + ... + seqN[i]`.  When
a sequence is shorter than the maximum, it is padded using the corresponding
`def` expression (evaluated once and cycled with modulo indexing).  Returns
all `n` results as a `Choice`.

This is used to build NIS-style entries like
`username:password:uid:gid:gecos:home:shell` by zipping separate attribute
sequences.

### `%deref{"ref_attr", "target_attr"}`

Reads the DN stored in `ref_attr` of the current source entry, fetches that
entry from the directory, and returns the value of `target_attr` from it.
If `ref_attr` is multi-valued, all referenced entries are fetched and their
`target_attr` values are returned as a `Choice`.

DNs excluded by `restrict_subtrees` / `ignore_subtrees` are skipped.

### `%deref_f{"ref_attr", "filter", "target_attr"}`

Like `%deref` but the referenced entry must also match `filter`.

### `%deref_r{"attr1", "attr2", ..., "attrN"}`

Recursive BFS deref.  Starting from the current entry, follows `attr1`
links transitively (newly discovered entries are added to the BFS queue),
then follows `attr2` links from all discovered entries, and so on until the
final hop, from which `attrN` values are collected.

Two arguments (`%deref_r{"member", "uid"}`) is the common case: follow
`member` DN references transitively and collect `uid` values.  This handles
nested group membership.

### `%deref_rf{"attr1","filter1","attr2","filter2",...,"attrN"}`

Recursive deref with per-hop filters.  Requires an odd number of arguments
(3 minimum).  Between each pair of attributes, the corresponding filter is
applied to the target entries before they are added to the next BFS wave.

`%deref_fr{...}` is an alias for `%deref_rf{...}`.

### `%referred{"set", "ref_attr", "target_attr"}`

Reverse deref: searches the source subtrees of `set` for entries that have
the current source entry's DN stored in `ref_attr`, then returns their
`target_attr` values.

Example: `%referred{"groups", "member", "cn"}` — find all group entries
that have this user's DN as a `member`, and return their `cn` values.

The set's search bases are resolved by name from the global plugin STATE.  If
`set` matches the current context's set name, `ctx.bases` is used directly.
Otherwise, the global `STATE` is queried via `crate::lookup_set_bases`.

### `%referred_r{"set", "ref_attr", ..., "target_attr"}`

Recursive BFS version of `%referred`.  Also supports a multi-hop form:
`%referred_r{"s1","r1","s2","r2","target"}` — find entries in set `s1` that
reference the current entry via `r1`, then find entries in set `s2` that
reference those via `r2`, and so on.  Requires an odd number of arguments.

### `%internal_sequence_number()`

Returns a monotonically increasing integer (a process-global `AtomicU32`).
Always produces a `Literal` segment so that `format_get_data` does not reject
it.  Used to assign unique sequence numbers to synthesized entries during
startup priming.

The sequence number resets to 1 each time the 389-ds process restarts.
Because `format_get_data` discards any template that produces a `Choice`, using
this function in an RDN template is safe — it always produces a single value.

### `%dribble_merge{"max","sep","fmt1","fmt2",...}`

Packs values from the format arguments into chunks no larger than `max` bytes,
separating values within a chunk with `sep` and starting a new chunk when
adding `sep` + the next value would exceed `max`.  Returns one attribute value
per chunk as a `Choice`.  Used to build NIS maps that have line-length limits.


## `format_get_data` vs `format_get_data_set`

```rust
pub fn format_get_data(ctx: &mut FormatCtx<'_>, fmt: &str) -> Option<String>
pub fn format_get_data_set(ctx: &mut FormatCtx<'_>, fmt: &str) -> Vec<String>
```

`format_get_data` returns `None` if the expansion contains any `Choice` segment
(i.e. any multi-valued attribute).  It is used for the RDN template
(`config.rdn_format`) where exactly one value is required.

`format_get_data_set` returns all results as a `Vec<String>` (possibly empty).
It is used for attribute format templates where multiple values are expected
and desired (e.g. a user with multiple `mail` addresses).
