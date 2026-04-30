// SPDX-License-Identifier: GPL-2.0-or-later
// Rust port of src/format.c — template-string expansion engine for the
// 389-ds Schema Compatibility plugin.
//
// The format language is described in detail in the module-level comment below.

//! Format-string expansion for the Schema Compatibility plugin.
//!
//! The engine expands template strings like `%{uid}`, `%merge{" ", %{cn}, %{sn}}`
//! or `%regsub{"%{uid}", "^(.*)$", "\\1"}` against LDAP entries.
//!
//! Entry points:
//! - [`format_get_data`]   — expand, return first result.
//! - [`format_get_data_set`] — expand, return all results.
//! - [`escape_for_filter`] — RFC 4515 escape helper.
//! - [`build_dn`]          — build a hex-encoded RDN + container DN.

use slapi_r_plugin::ffi;
use slapi_r_plugin::prelude::*;
use slapi_r_plugin::{log_error_ext, log_error_fn};
use slapi_r_plugin::search::Search;
use slapi_r_plugin::dn::Sdn;

use std::ffi::CString;

// ── Public context type ───────────────────────────────────────────────────────

/// Expansion context passed to every expand call.
pub struct FormatCtx<'a> {
    /// The real source entry whose attributes are being expanded.
    pub entry:             &'a EntryRef,
    /// Normalized DN of the compat group (e.g. `cn=compat,dc=example,dc=com`).
    /// Used to resolve cross-set references and to scope NSS searches.
    pub group:             &'a str,
    /// Name of the compat set within the group (e.g. `users`, `groups`, or
    /// empty string for the default set).
    pub set:               &'a str,
    /// Characters (using C-style escapes like `\n`, `\t`) that are disallowed
    /// in expanded attribute values.  Empty string ⇒ no filtering.
    pub disallowed:        &'a str,
    /// Only emit values whose DN is under one of these subtrees (from
    /// `schema-compat-restrict-subtree`).  Empty slice ⇒ no restriction.
    pub restrict_subtrees: &'a [Sdn],
    /// Suppress values whose DN falls under any of these subtrees (from
    /// `schema-compat-ignore-subtree`).  Empty slice ⇒ no filtering.
    pub ignore_subtrees:   &'a [Sdn],
    /// SLAPI plugin identity token; passed to internal DS search calls.
    pub plugin_id:         PluginIdRef,
    /// LDAP search bases configured for this compat set (schema-compat-search-base).
    /// Used by `referred` and `referred_r` to locate source entries that point back
    /// at the current entry.
    pub bases:             &'a [Sdn],
}

// ── Internal segment representation ──────────────────────────────────────────

/// An expansion is broken into a sequence of `Segment`s.
///
/// `Literal` carries fixed text; `Choice` carries a set of alternative values
/// that appear at that position (multi-valued attributes).
#[derive(Debug, Clone)]
enum Segment {
    Literal(String),
    Choice(Vec<String>),
}

// ── Error type ────────────────────────────────────────────────────────────────

#[derive(Debug)]
enum ExpandError {
    /// Attribute absent, condition false, etc.
    NoValue,
    /// Malformed format string.
    Invalid,
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Expand `fmt` and return the single result, or `None` on failure.
///
/// Matches the C `format_get_data` behaviour: passes `outbuf_choices=NULL` to the
/// expansion engine, which means `format_single` returns an empty berval (and
/// fails) whenever an attribute has more than one value.  If any segment resolves
/// to a multi-valued `Choice`, we return `None` — callers that want all values
/// must use `format_get_data_set`.
pub fn format_get_data(ctx: &mut FormatCtx<'_>, fmt: &str) -> Option<String> {
    let segments = expand(ctx, fmt).ok()?;
    if segments.iter().any(|s| matches!(s, Segment::Choice(_))) {
        return None;
    }
    Some(segments_first(&segments))
}

/// Expand `fmt` and return all possible results (Cartesian product of choices).
pub fn format_get_data_set(ctx: &mut FormatCtx<'_>, fmt: &str) -> Vec<String> {
    match expand(ctx, fmt) {
        Ok(segments) => segments_all(&segments),
        Err(_) => vec![],
    }
}

/// Escape a string for use as an LDAP RDN value (RFC 4514, minimal escaping).
///
/// Only the characters that must always be escaped are hex-encoded (using
/// uppercase hex): NUL, `\`, `"`, `+`, `,`, `;`, `<`, `>`, `=`.  A leading
/// `#` and leading/trailing spaces are also hex-encoded.  Internal spaces are
/// kept as literals — this matches the display form used by `ldapsearch`.
pub fn escape_rdn_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len() + 16);

    let hex = |out: &mut String, b: u8| {
        out.push('\\');
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0').to_ascii_uppercase());
        out.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0').to_ascii_uppercase());
    };

    for (i, &b) in bytes.iter().enumerate() {
        let must_escape =
            matches!(b, 0x00 | b'\\' | b'"' | b'+' | b',' | b';' | b'<' | b'>' | b'=');
        let positional_escape =
            (b == b'#' && i == 0) || (b == b' ' && (i == 0 || i == bytes.len() - 1));
        if must_escape || positional_escape {
            hex(&mut out, b);
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Escape a string for use as an LDAP filter value (RFC 4515).
///
/// The characters `*`, `(`, `)`, `\`, and NUL are percent-hex-encoded.
pub fn escape_for_filter(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'*' => out.push_str("\\2a"),
            b'(' => out.push_str("\\28"),
            b')' => out.push_str("\\29"),
            b'\\' => out.push_str("\\5c"),
            0 => out.push_str("\\00"),
            _ => out.push(b as char),
        }
    }
    out
}

/// Build a DN by hex-encoding `value` into `attribute=\HH...,container`.
///
/// Returns `None` if the SLAPI DN building calls fail.
pub fn build_dn(attribute: &str, value: &str, container: &str) -> Option<String> {
    // Hex-encode every byte of value: each byte becomes \XY
    let hex_chars: &[u8] = b"0123456789ABCDEF";
    let mut hex_val = Vec::with_capacity(value.len() * 3 + 1);
    for b in value.bytes() {
        hex_val.push(b'\\');
        hex_val.push(hex_chars[((b & 0xf0) >> 4) as usize]);
        hex_val.push(hex_chars[(b & 0x0f) as usize]);
    }
    let hex_str = String::from_utf8(hex_val).ok()?;

    let c_attr = CString::new(attribute).ok()?;
    let c_val = CString::new(hex_str.as_str()).ok()?;
    let c_container = CString::new(container).ok()?;

    // SAFETY: all CStrings are valid; SLAPI functions are called with valid
    // pointers.  We free every allocation before returning.
    unsafe {
        let rdn = ffi::slapi_rdn_new();
        if rdn.is_null() {
            return None;
        }
        let rc = ffi::slapi_rdn_add(rdn, c_attr.as_ptr(), c_val.as_ptr());
        if rc != 1 {
            let mut rp = rdn;
            ffi::slapi_rdn_free(&mut rp);
            return None;
        }
        let sdn = ffi::slapi_sdn_new_dn_byval(c_container.as_ptr());
        if sdn.is_null() {
            let mut rp = rdn;
            ffi::slapi_rdn_free(&mut rp);
            return None;
        }
        // slapi_sdn_add_rdn returns the same sdn (ownership stays with sdn).
        ffi::slapi_sdn_add_rdn(sdn, rdn);
        let ndn_ptr = ffi::slapi_sdn_get_ndn(sdn);
        let result = if ndn_ptr.is_null() {
            None
        } else {
            std::ffi::CStr::from_ptr(ndn_ptr)
                .to_str()
                .ok()
                .map(str::to_owned)
        };
        let mut sp = sdn;
        ffi::slapi_sdn_free(&mut sp);
        let mut rp = rdn;
        ffi::slapi_rdn_free(&mut rp);
        result
    }
}

// ── Segment helpers ───────────────────────────────────────────────────────────

/// Concatenate segments, taking the first alternative of each Choice.
fn segments_first(segs: &[Segment]) -> String {
    let mut out = String::new();
    for seg in segs {
        match seg {
            Segment::Literal(s) => out.push_str(s),
            Segment::Choice(v) => {
                if let Some(first) = v.first() {
                    out.push_str(first);
                }
            }
        }
    }
    out
}

/// Compute the Cartesian product of segments, producing all result strings.
fn segments_all(segs: &[Segment]) -> Vec<String> {
    // Start with one empty result.
    let mut results: Vec<String> = vec![String::new()];
    for seg in segs {
        match seg {
            Segment::Literal(s) => {
                for r in &mut results {
                    r.push_str(s);
                }
            }
            Segment::Choice(choices) => {
                let prev = std::mem::take(&mut results);
                for base in &prev {
                    for alt in choices {
                        let mut s = base.clone();
                        s.push_str(alt);
                        results.push(s);
                    }
                }
                // Degenerate: empty choice means no results.
                if choices.is_empty() {
                    results.clear();
                }
            }
        }
    }
    results
}

// ── Subtree location check ────────────────────────────────────────────────────

/// Return `true` if `dn_sdn` should be excluded from deref traversal.
///
/// Excluded when:
/// - `restrict_subtrees` is non-empty and `dn_sdn` is not within any of them, OR
/// - `dn_sdn` falls within any entry of `ignore_subtrees`.
fn is_dn_excluded(dn_sdn: &Sdn, restrict_subtrees: &[Sdn], ignore_subtrees: &[Sdn]) -> bool {
    if !restrict_subtrees.is_empty() {
        let in_restrict = restrict_subtrees.iter().any(|s| dn_sdn.is_below_suffix(&**s));
        if !in_restrict {
            return true;
        }
    }
    ignore_subtrees.iter().any(|s| dn_sdn.is_below_suffix(&**s))
}

// ── Disallowed-character check ────────────────────────────────────────────────

/// Interpret C-style escape sequences in `disallowed` and check whether `val`
/// contains any of the resulting characters.  Returns `true` if a disallowed
/// character is found.
fn contains_disallowed(val: &str, disallowed: &str) -> bool {
    if disallowed.is_empty() {
        return false;
    }
    let bytes = disallowed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c: u8 = if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'\\' => b'\\',
                b'a' => b'\x07',
                b'b' => b'\x08',
                b'f' => b'\x0c',
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => b'\x0b',
                other => other,
            }
        } else {
            bytes[i]
        };
        i += 1;
        if val.as_bytes().contains(&c) {
            return true;
        }
    }
    false
}

/// Return attribute values from the entry, filtering out any that contain
/// disallowed characters.  Returns an empty `Vec` if the attribute is absent.
fn get_attr_filtered(ctx: &FormatCtx<'_>, attr: &str) -> Vec<String> {
    let vals = ctx.entry.get_attr_strings(attr);
    if ctx.disallowed.is_empty() {
        vals
    } else {
        vals.into_iter()
            .filter(|v| !contains_disallowed(v, ctx.disallowed))
            .collect()
    }
}

// ── format_find_closer ────────────────────────────────────────────────────────

/// Find the matching closing brace/paren in `s`.
///
/// `pair` is a two-character string `"openclose"` (e.g. `"{}"` or `"()"`).
/// The first character of `s` must be the opener.  Handles nesting and
/// double-quoted strings (quoted sections do not count toward nesting depth).
///
/// Returns the byte offset of the matching closer within `s`, or `None` if
/// not found.
fn format_find_closer(pair: (u8, u8), s: &[u8]) -> Option<usize> {
    let (opener, closer) = pair;
    let mut level = 0i32;
    let mut dq = false;
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' {
            i += 2;
            continue;
        }
        if s[i] == b'"' {
            dq = !dq;
            i += 1;
            continue;
        }
        if !dq {
            if s[i] == opener {
                level += 1;
            } else if s[i] == closer {
                level -= 1;
                if level == 0 {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

// ── Argument parser ───────────────────────────────────────────────────────────

/// Parse a function argument string into tokens.
///
/// Tokens are delimited by `"..."`.  `\"` inside quotes is a literal `"`.
/// Characters outside quotes (commas, spaces) are ignored.
///
/// Example: `r#""sep", "fmt1", "fmt2""#` → `["sep", "fmt1", "fmt2"]`.
fn parse_args(args: &str) -> Vec<String> {
    let mut result = Vec::new();
    let bytes = args.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            // Start of a token.
            i += 1;
            let mut token = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    // Escaped character: include the next byte literally.
                    i += 1;
                    token.push(bytes[i] as char);
                } else {
                    token.push(bytes[i] as char);
                }
                i += 1;
            }
            // Skip closing '"'.
            if i < bytes.len() {
                i += 1;
            }
            result.push(token);
        } else {
            i += 1;
        }
    }
    result
}

// ── Glob-based trim (fnmatch) ─────────────────────────────────────────────────

/// Trim the shortest prefix of `val` that matches `pattern` (shell glob).
/// Returns `val` unchanged if no prefix matches.
fn trim_shortest_prefix(val: &str, pattern: &str) -> String {
    let Ok(c_pat) = CString::new(pattern) else {
        return val.to_owned();
    };
    for i in 0..=val.len() {
        let prefix = &val[..i];
        let Ok(c_prefix) = CString::new(prefix) else {
            continue;
        };
        // SAFETY: both pointers are valid NUL-terminated C strings.
        let rc = unsafe { libc::fnmatch(c_pat.as_ptr(), c_prefix.as_ptr(), 0) };
        if rc == 0 {
            return val[i..].to_owned();
        }
    }
    val.to_owned()
}

/// Trim the longest prefix of `val` that matches `pattern` (shell glob).
/// Returns `val` unchanged if no prefix matches.
fn trim_longest_prefix(val: &str, pattern: &str) -> String {
    let Ok(c_pat) = CString::new(pattern) else {
        return val.to_owned();
    };
    // Iterate from longest to shortest prefix.
    for i in (0..=val.len()).rev() {
        let prefix = &val[..i];
        let Ok(c_prefix) = CString::new(prefix) else {
            continue;
        };
        // SAFETY: both pointers are valid NUL-terminated C strings.
        let rc = unsafe { libc::fnmatch(c_pat.as_ptr(), c_prefix.as_ptr(), 0) };
        if rc == 0 {
            return val[i..].to_owned();
        }
    }
    val.to_owned()
}

/// Trim the shortest suffix of `val` that matches `pattern`.
fn trim_shortest_suffix(val: &str, pattern: &str) -> String {
    let Ok(c_pat) = CString::new(pattern) else {
        return val.to_owned();
    };
    for i in 0..=val.len() {
        let suffix = &val[val.len() - i..];
        let Ok(c_suffix) = CString::new(suffix) else {
            continue;
        };
        // SAFETY: both pointers are valid NUL-terminated C strings.
        let rc = unsafe { libc::fnmatch(c_pat.as_ptr(), c_suffix.as_ptr(), 0) };
        if rc == 0 {
            return val[..val.len() - i].to_owned();
        }
    }
    val.to_owned()
}

/// Trim the longest suffix of `val` that matches `pattern`.
fn trim_longest_suffix(val: &str, pattern: &str) -> String {
    let Ok(c_pat) = CString::new(pattern) else {
        return val.to_owned();
    };
    for i in (0..=val.len()).rev() {
        let suffix = &val[val.len() - i..];
        let Ok(c_suffix) = CString::new(suffix) else {
            continue;
        };
        // SAFETY: both pointers are valid NUL-terminated C strings.
        let rc = unsafe { libc::fnmatch(c_pat.as_ptr(), c_suffix.as_ptr(), 0) };
        if rc == 0 {
            return val[..val.len() - i].to_owned();
        }
    }
    val.to_owned()
}

// ── POSIX regex helpers ───────────────────────────────────────────────────────

const REG_EXTENDED: libc::c_int = libc::REG_EXTENDED;
const REG_ICASE: libc::c_int = libc::REG_ICASE;

/// Match `value` against the extended POSIX regex `pattern`.
/// Returns `true` when it matches.
fn regex_match(pattern: &str, value: &str, icase: bool) -> bool {
    let Ok(c_pat) = CString::new(pattern) else {
        return false;
    };
    let Ok(c_val) = CString::new(value) else {
        return false;
    };
    unsafe {
        let mut reg: libc::regex_t = std::mem::zeroed();
        let flags = REG_EXTENDED | libc::REG_NOSUB | if icase { REG_ICASE } else { 0 };
        // SAFETY: c_pat is a valid NUL-terminated string; reg is zeroed.
        if libc::regcomp(&mut reg, c_pat.as_ptr(), flags) != 0 {
            return false;
        }
        let mut m: libc::regmatch_t = std::mem::zeroed();
        let matched = libc::regexec(&reg, c_val.as_ptr(), 1, &mut m, 0) == 0;
        libc::regfree(&mut reg);
        matched
    }
}

/// Apply extended POSIX regex substitution.
///
/// `template` uses `%0`..`%9` for capture groups and `%%` for a literal `%`.
/// Returns `Some(result)` if `pattern` matches `value`, or `None` otherwise.
fn regex_sub(pattern: &str, value: &str, template: &str, icase: bool) -> Option<String> {
    let Ok(c_pat) = CString::new(pattern) else {
        return None;
    };
    let Ok(c_val) = CString::new(value) else {
        return None;
    };
    const NMATCHES: usize = 10;
    unsafe {
        let mut reg: libc::regex_t = std::mem::zeroed();
        let flags = REG_EXTENDED | if icase { REG_ICASE } else { 0 };
        // SAFETY: c_pat is valid; reg is zeroed.
        if libc::regcomp(&mut reg, c_pat.as_ptr(), flags) != 0 {
            return None;
        }
        let mut matches: [libc::regmatch_t; NMATCHES] = std::mem::zeroed();
        let rc = libc::regexec(&reg, c_val.as_ptr(), NMATCHES, matches.as_mut_ptr(), 0);
        libc::regfree(&mut reg);
        if rc != 0 {
            return None;
        }
        // Build output from template.
        let val_bytes = value.as_bytes();
        let tmpl_bytes = template.as_bytes();
        let mut out = String::new();
        let mut i = 0usize;
        while i < tmpl_bytes.len() {
            if tmpl_bytes[i] == b'%' && i + 1 < tmpl_bytes.len() {
                i += 1;
                match tmpl_bytes[i] {
                    b'%' => {
                        out.push('%');
                    }
                    d @ b'0'..=b'9' => {
                        let m = (d - b'0') as usize;
                        let rm = &matches[m];
                        if rm.rm_so != -1 {
                            let start = rm.rm_so as usize;
                            let end = rm.rm_eo as usize;
                            if end <= val_bytes.len() {
                                if let Ok(s) = std::str::from_utf8(&val_bytes[start..end]) {
                                    out.push_str(s);
                                }
                            }
                        }
                    }
                    other => {
                        out.push('%');
                        out.push(other as char);
                    }
                }
            } else {
                out.push(tmpl_bytes[i] as char);
            }
            i += 1;
        }
        Some(out)
    }
}

// ── Simple expression expansion ───────────────────────────────────────────────

// The kind of trim operation identified by the `#` / `%` modifier: (name, pattern).
type TrimOp<'s> = (&'static str, &'s str);

// Parse a trim modifier from `rest` (which starts with `#` or `%`).
// Returns `(op_name, pattern)`.
fn parse_trim_op(rest: &str) -> TrimOp<'_> {
    if let Some(pat) = rest.strip_prefix("##") {
        ("##", pat)
    } else if let Some(pat) = rest.strip_prefix("%%") {
        ("%%", pat)
    } else if let Some(pat) = rest.strip_prefix('#') {
        ("#", pat)
    } else {
        // Must start with '%'
        ("%", &rest[1..])
    }
}

/// Expand `%{expr}` — a simple attribute expression.
///
/// `expr` may contain:
/// - `attr` — single value
/// - `attr:-default` — value or default
/// - `attr:+alternate` — alternate if attr present
/// - `attr:default` — same as `:-`
/// - `attr#pattern` — strip shortest prefix matching glob
/// - `attr##pattern` — strip longest prefix matching glob
/// - `attr%pattern` — strip shortest suffix matching glob
/// - `attr%%pattern` — strip longest suffix matching glob
fn expand_simple(ctx: &mut FormatCtx<'_>, expr: &str) -> Result<Vec<Segment>, ExpandError> {
    // Determine whether trim operators precede any ':' modifier.
    let trim_pos = expr.find(['#', '%']);
    let colon_pos = expr.find(':');

    // attr, trim_op, default_value, alternate_value
    let attr: &str;
    let mut trim_op: Option<TrimOp<'_>> = None;
    let mut default_value: Option<&str> = None;
    let mut alternate_value: Option<&str> = None;

    match (trim_pos, colon_pos) {
        (Some(tp), Some(cp)) if tp < cp => {
            // Trim operator before colon.
            let (a, rest) = expr.split_at(tp);
            attr = a;
            trim_op = Some(parse_trim_op(rest));
        }
        (_, Some(cp)) => {
            // Colon modifier (or no trim op).
            let (a, rest) = expr.split_at(cp);
            attr = a;
            let rest = &rest[1..]; // skip ':'
            if let Some(r) = rest.strip_prefix('+') {
                alternate_value = Some(r);
            } else if let Some(r) = rest.strip_prefix('-') {
                default_value = Some(r);
            } else {
                default_value = Some(rest);
            }
        }
        (Some(tp), None) => {
            // Trim op, no colon.
            let (a, rest) = expr.split_at(tp);
            attr = a;
            trim_op = Some(parse_trim_op(rest));
        }
        (None, None) => {
            attr = expr;
        }
    }

    let vals = get_attr_filtered(ctx, attr);

    if vals.is_empty() {
        // Attribute absent or all values filtered out.
        if let Some(def) = default_value {
            // Expand the default expression recursively.
            return expand(ctx, def);
        }
        if let Some(_alt) = alternate_value {
            // attr:+alternate — attr absent → fail
            return Err(ExpandError::NoValue);
        }
        return Err(ExpandError::NoValue);
    }

    // Attribute is present.
    if let Some(alt) = alternate_value {
        // attr:+alternate — attr present → expand alternate
        return expand(ctx, alt);
    }

    if vals.len() == 1 {
        // Single value — apply trim if needed and return as Literal.
        let mut v = vals.into_iter().next().unwrap();
        if let Some((op, pattern)) = trim_op {
            v = match op {
                "#" => trim_shortest_prefix(&v, pattern),
                "##" => trim_longest_prefix(&v, pattern),
                "%" => trim_shortest_suffix(&v, pattern),
                "%%" => trim_longest_suffix(&v, pattern),
                _ => v,
            };
        }
        return Ok(vec![Segment::Literal(v)]);
    }

    // Multiple values — apply trim to each and return as Choice.
    let processed: Vec<String> = if let Some((op, pattern)) = trim_op {
        vals.into_iter()
            .map(|v| match op {
                "#" => trim_shortest_prefix(&v, pattern),
                "##" => trim_longest_prefix(&v, pattern),
                "%" => trim_shortest_suffix(&v, pattern),
                "%%" => trim_longest_suffix(&v, pattern),
                _ => v,
            })
            .collect()
    } else {
        vals
    };
    Ok(vec![Segment::Choice(processed)])
}

// ── Function implementations ──────────────────────────────────────────────────

/// `merge("sep", "fmt1", "fmt2", ...)` — expand each fmt and join with sep.
fn fn_merge(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.is_empty() {
        log_error_fn!(ErrorLevel::Plugin, "format_merge", "requires at least one argument");
        return Err(ExpandError::Invalid);
    }
    let sep = &args[0];
    let mut parts: Vec<String> = Vec::new();
    for fmt in &args[1..] {
        let vals = format_get_data_set(ctx, fmt);
        for v in vals {
            parts.push(v);
        }
    }
    if parts.is_empty() {
        return Err(ExpandError::NoValue);
    }
    let merged = parts.join(sep.as_str());
    Ok(vec![Segment::Literal(merged)])
}

/// `first("fmt", "default")` — lexicographically first result of fmt.
fn fn_first(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.is_empty() {
        log_error_fn!(ErrorLevel::Plugin, "format_first", "requires at least one argument");
        return Err(ExpandError::Invalid);
    }
    let fmt = &args[0];
    let mut vals = format_get_data_set(ctx, fmt);
    if vals.is_empty() {
        if args.len() >= 2 {
            return expand(ctx, &args[1]);
        }
        log_error_fn!(ErrorLevel::Plugin, "format_first", "no values and no default");
        return Err(ExpandError::NoValue);
    }
    vals.sort();
    let first = vals.into_iter().next().unwrap();
    Ok(vec![Segment::Literal(first)])
}

/// `default("expr1", "expr2", ...)` — first expression that succeeds.
fn fn_default(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 2 {
        log_error_fn!(ErrorLevel::Plugin, "format_default", "requires at least two arguments");
        return Err(ExpandError::Invalid);
    }
    for fmt in args {
        if let Ok(segs) = expand(ctx, fmt) {
            return Ok(segs);
        }
    }
    Err(ExpandError::NoValue)
}

/// `ifeq("attr", "val_expr", "true_expr", "false_expr")` — conditional.
fn fn_ifeq(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() != 4 {
        log_error_fn!(ErrorLevel::Plugin, "format_ifeq", "requires exactly 4 arguments (got {})", args.len());
        return Err(ExpandError::Invalid);
    }
    let attr_name = &args[0];
    let val_expr = &args[1];
    let true_expr = &args[2];
    let false_expr = &args[3];

    // Expand val_expr to get comparison candidates.
    let candidates = format_get_data_set(ctx, val_expr);
    // Check whether any candidate matches the attribute value.
    // C plugin uses slapi_vattr_value_compare with case-insensitive matching rules,
    // so we use eq_ignore_ascii_case here.
    let attr_vals = get_attr_filtered(ctx, attr_name);
    let matched = candidates
        .iter()
        .any(|c| attr_vals.iter().any(|a| a.eq_ignore_ascii_case(c)));
    let branch = if matched { true_expr } else { false_expr };
    expand(ctx, branch)
}

/// Generic match helper — apply `match_fn` to each value of the first arg.
fn fn_match_generic<F>(
    ctx: &mut FormatCtx<'_>,
    args: &[String],
    fname: &str,
    multi: bool,
    match_fn: F,
) -> Result<Vec<Segment>, ExpandError>
where
    F: Fn(&str, &[String]) -> Option<String>,
{
    if args.len() < 2 {
        log_error_fn!(ErrorLevel::Plugin, fname, "requires at least 2 arguments");
        return Err(ExpandError::Invalid);
    }
    let expr = &args[0];
    let pattern = &args[1];
    let extra_args = &args[2..];
    let values = format_get_data_set(ctx, expr);
    let mut matches: Vec<String> = values
        .iter()
        .filter_map(|v| {
            // extra_args is passed as extra context for regsub template.
            let mut all_args: Vec<String> = vec![pattern.clone()];
            all_args.extend_from_slice(extra_args);
            match_fn(v, &all_args)
        })
        .collect();

    if multi {
        // multi-value: return all matches.
        if matches.is_empty() {
            return Err(ExpandError::NoValue);
        }
        return Ok(vec![Segment::Choice(matches)]);
    }

    // Single-value: exactly one match required; else use default if available.
    if matches.len() == 1 {
        return Ok(vec![Segment::Literal(matches.remove(0))]);
    }

    // No match or multiple matches.
    let default_idx = args.len().saturating_sub(1);
    if matches.is_empty() || matches.len() > 1 {
        // Try a default argument if there are more than 2 (pattern already at [1]).
        let default_arg_pos = extra_args.len().checked_sub(1);
        if let Some(pos) = default_arg_pos {
            if let Some(def) = extra_args.get(pos) {
                if let Ok(segs) = expand(ctx, def) {
                    return Ok(segs);
                }
            }
        }
        let _ = default_idx;
    }

    if matches.is_empty() {
        Err(ExpandError::NoValue)
    } else {
        // Multiple matches: no default available.
        Err(ExpandError::NoValue)
    }
}

/// `match("expr", "pattern")` — values that equal pattern exactly (glob).
fn fn_match(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    fn_match_generic(ctx, args, "format_match", false, |val, args| {
        let pattern = args.first().map(String::as_str).unwrap_or("");
        let Ok(c_pat) = CString::new(pattern) else {
            return None;
        };
        let Ok(c_val) = CString::new(val) else {
            return None;
        };
        // SAFETY: both are valid NUL-terminated strings.
        let rc = unsafe { libc::fnmatch(c_pat.as_ptr(), c_val.as_ptr(), 0) };
        if rc == 0 { Some(val.to_owned()) } else { None }
    })
}

/// `mmatch("expr", "pattern")` — multi-value match.
fn fn_mmatch(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    fn_match_generic(ctx, args, "format_mmatch", true, |val, args| {
        let pattern = args.first().map(String::as_str).unwrap_or("");
        let Ok(c_pat) = CString::new(pattern) else {
            return None;
        };
        let Ok(c_val) = CString::new(val) else {
            return None;
        };
        // SAFETY: both are valid NUL-terminated strings.
        let rc = unsafe { libc::fnmatch(c_pat.as_ptr(), c_val.as_ptr(), 0) };
        if rc == 0 { Some(val.to_owned()) } else { None }
    })
}

/// `regmatch("expr", "pattern")` — values matching POSIX extended regex.
fn fn_regmatch(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    fn_match_generic(ctx, args, "format_regmatch", false, |val, args| {
        let pattern = args.first().map(String::as_str).unwrap_or("");
        if regex_match(pattern, val, false) { Some(val.to_owned()) } else { None }
    })
}

/// `regmatchi("expr", "pattern")` — case-insensitive regmatch.
fn fn_regmatchi(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    fn_match_generic(ctx, args, "format_regmatchi", false, |val, args| {
        let pattern = args.first().map(String::as_str).unwrap_or("");
        if regex_match(pattern, val, true) { Some(val.to_owned()) } else { None }
    })
}

/// `mregmatch("expr", "pattern")` — multi-value regex match.
fn fn_mregmatch(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    fn_match_generic(ctx, args, "format_mregmatch", true, |val, args| {
        let pattern = args.first().map(String::as_str).unwrap_or("");
        if regex_match(pattern, val, false) { Some(val.to_owned()) } else { None }
    })
}

/// `mregmatchi("expr", "pattern")` — multi-value case-insensitive regex match.
fn fn_mregmatchi(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    fn_match_generic(ctx, args, "format_mregmatchi", true, |val, args| {
        let pattern = args.first().map(String::as_str).unwrap_or("");
        if regex_match(pattern, val, true) { Some(val.to_owned()) } else { None }
    })
}

/// `regsub("expr", "pattern", "template")` — regex substitution.
fn fn_regsub(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 3 {
        log_error_fn!(ErrorLevel::Plugin, "format_regsub", "requires 3 arguments");
        return Err(ExpandError::Invalid);
    }
    fn_match_generic(ctx, args, "format_regsub", false, |val, a| {
        let pattern = a.first().map(String::as_str).unwrap_or("");
        let template = a.get(1).map(String::as_str).unwrap_or("");
        regex_sub(pattern, val, template, false)
    })
}

/// `regsubi("expr", "pattern", "template")` — case-insensitive regsub.
fn fn_regsubi(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 3 {
        log_error_fn!(ErrorLevel::Plugin, "format_regsubi", "requires 3 arguments");
        return Err(ExpandError::Invalid);
    }
    fn_match_generic(ctx, args, "format_regsubi", false, |val, a| {
        let pattern = a.first().map(String::as_str).unwrap_or("");
        let template = a.get(1).map(String::as_str).unwrap_or("");
        regex_sub(pattern, val, template, true)
    })
}

/// `mregsub("expr", "pattern", "template")` — multi-value regsub.
fn fn_mregsub(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 3 {
        log_error_fn!(ErrorLevel::Plugin, "format_mregsub", "requires 3 arguments");
        return Err(ExpandError::Invalid);
    }
    fn_match_generic(ctx, args, "format_mregsub", true, |val, a| {
        let pattern = a.first().map(String::as_str).unwrap_or("");
        let template = a.get(1).map(String::as_str).unwrap_or("");
        regex_sub(pattern, val, template, false)
    })
}

/// `mregsubi("expr", "pattern", "template")` — multi-value case-insensitive regsub.
fn fn_mregsubi(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 3 {
        log_error_fn!(ErrorLevel::Plugin, "format_mregsubi", "requires 3 arguments");
        return Err(ExpandError::Invalid);
    }
    fn_match_generic(ctx, args, "format_mregsubi", true, |val, a| {
        let pattern = a.first().map(String::as_str).unwrap_or("");
        let template = a.get(1).map(String::as_str).unwrap_or("");
        regex_sub(pattern, val, template, true)
    })
}

/// `sort("expr")` — sort resulting values.
fn fn_sort(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() != 1 {
        log_error_fn!(ErrorLevel::Plugin, "format_sort", "requires exactly one argument");
        return Err(ExpandError::Invalid);
    }
    let mut vals = format_get_data_set(ctx, &args[0]);
    if vals.is_empty() {
        return Err(ExpandError::NoValue);
    }
    vals.sort();
    Ok(vec![Segment::Choice(vals)])
}

/// `unique("expr")` — deduplicate values.
fn fn_unique(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.is_empty() {
        log_error_fn!(ErrorLevel::Plugin, "format_unique", "requires at least one argument");
        return Err(ExpandError::Invalid);
    }
    let vals = format_get_data_set(ctx, &args[0]);
    if vals.is_empty() {
        if args.len() >= 2 {
            return expand(ctx, &args[1]);
        }
        return Err(ExpandError::NoValue);
    }
    let mut seen: Vec<String> = Vec::new();
    for v in vals {
        if !seen.contains(&v) {
            seen.push(v);
        }
    }
    if seen.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if seen.len() == 1 {
        Ok(vec![Segment::Literal(seen.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(seen)])
    }
}

/// `deref("ref_attr", "target_attr")` — follow DN references.
fn fn_deref(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 2 {
        log_error_fn!(ErrorLevel::Plugin, "format_deref", "requires 2 arguments");
        return Err(ExpandError::Invalid);
    }
    let ref_attr = &args[0];
    let target_attr = args.last().unwrap();
    let dns = ctx.entry.get_attr_strings(ref_attr);
    let mut results: Vec<String> = Vec::new();
    for dn_str in dns {
        if let Ok(sdn) = Sdn::try_from(dn_str.as_str()) {
            if is_dn_excluded(&sdn, ctx.restrict_subtrees, ctx.ignore_subtrees) {
                continue;
            }
            let target = target_attr.clone();
            if let Err(e) = Search::for_each(
                &sdn,
                SearchScope::Base,
                "(objectClass=*)",
                ctx.plugin_id,
                |entry| {
                    results.extend(entry.get_attr_strings(&target));
                },
            ) {
                log_error_fn!(ErrorLevel::Error, "format_deref",
                    "search failed base={} attr={}: {:?}", dn_str, target_attr, e);
            }
        }
    }
    if results.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if results.len() == 1 {
        Ok(vec![Segment::Literal(results.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(results)])
    }
}

/// `deref_f("ref_attr", "filter", "target_attr")` — deref with filter.
fn fn_deref_f(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 3 {
        log_error_fn!(ErrorLevel::Plugin, "format_deref_f", "requires 3 arguments");
        return Err(ExpandError::Invalid);
    }
    let ref_attr = &args[0];
    let filter = &args[1];
    let target_attr = &args[2];
    let dns = ctx.entry.get_attr_strings(ref_attr);
    let mut results: Vec<String> = Vec::new();
    for dn_str in dns {
        if let Ok(sdn) = Sdn::try_from(dn_str.as_str()) {
            if is_dn_excluded(&sdn, ctx.restrict_subtrees, ctx.ignore_subtrees) {
                continue;
            }
            let ta = target_attr.clone();
            if let Err(e) = Search::for_each(
                &sdn,
                SearchScope::Base,
                filter.as_str(),
                ctx.plugin_id,
                |entry| {
                    results.extend(entry.get_attr_strings(&ta));
                },
            ) {
                log_error_fn!(ErrorLevel::Error, "format_deref_f",
                    "search failed base={} filter={}: {:?}", dn_str, filter, e);
            }
        }
    }
    if results.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if results.len() == 1 {
        Ok(vec![Segment::Literal(results.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(results)])
    }
}

/// `deref_r("attr1", "attr2", ..., "attrN")` — recursive multi-hop deref.
///
/// Starting from the current entry, BFS-follows `attr1` links recursively
/// (expanding any newly found entries at the same hop level), then `attr2`,
/// …, and finally collects `attrN` values from the last-hop entries.
///
/// With two args this is equivalent to recursively following `attr1` then
/// reading `attr2` — i.e. it handles transitive group membership.
fn fn_deref_r(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 2 {
        log_error_fn!(ErrorLevel::Plugin, "format_deref_r", "requires at least 2 arguments");
        return Err(ExpandError::Invalid);
    }

    let n_links = args.len();
    let start_dn = ctx.entry.get_sdnref().to_dn_string();

    // BFS queue of DNs to examine at the current link phase.
    let mut current: Vec<String> = vec![start_dn.clone()];
    // visited tracks every DN ever enqueued (normalised) to prevent cycles.
    let mut visited: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    visited.insert(start_dn.to_ascii_lowercase());

    let mut results: Vec<String> = Vec::new();

    for i in 0..n_links {
        let attr = &args[i];
        let is_last = i == n_links - 1;
        // `next` accumulates entries discovered in this phase for the next phase.
        let mut next: Vec<String> = Vec::new();

        // Walk `current`, which may grow during iteration (BFS expansion within
        // this phase — matches the C format_deref_rx behaviour where `these`
        // grows as new entries are discovered while following intermediate links).
        let mut j = 0;
        while j < current.len() {
            let dn_str = current[j].clone();
            j += 1;

            if let Ok(sdn) = Sdn::try_from(dn_str.as_str()) {
                if is_dn_excluded(&sdn, ctx.restrict_subtrees, ctx.ignore_subtrees) {
                    continue;
                }
                let ta = attr.clone();
                let mut values: Vec<String> = Vec::new();
                if let Err(e) = Search::for_each(
                    &sdn,
                    SearchScope::Base,
                    "(objectClass=*)",
                    ctx.plugin_id,
                    |entry| {
                        values.extend(entry.get_attr_strings(&ta));
                    },
                ) {
                    log_error_fn!(ErrorLevel::Error, "format_deref_r",
                        "search failed base={} attr={}: {:?}", dn_str, ta, e);
                }

                if is_last {
                    results.extend(values);
                } else {
                    for new_dn in values {
                        if let Ok(new_sdn) = Sdn::try_from(new_dn.as_str()) {
                            if is_dn_excluded(&new_sdn, ctx.restrict_subtrees, ctx.ignore_subtrees) {
                                continue;
                            }
                        }
                        let norm = new_dn.to_ascii_lowercase();
                        if visited.insert(norm) {
                            // Add to current (recursive expansion at this
                            // phase) AND to next (to carry into next phase).
                            current.push(new_dn.clone());
                            next.push(new_dn);
                        }
                    }
                }
            }
        }

        if !is_last {
            current = next;
        }
    }

    if results.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if results.len() == 1 {
        Ok(vec![Segment::Literal(results.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(results)])
    }
}

/// `deref_rf("attr1","filter1","attr2","filter2",...,"attrN")` — recursive
/// deref with per-hop filters.
///
/// Like `deref_r` but with a filter between each pair of attributes.
/// The argument pattern is `attr1, filter1, attr2, filter2, ..., attrN`
/// (odd arg count ≥ 3).
///
/// The filter at position i (`args[i*2+1]`) is applied to the TARGET ENTRIES
/// found by following `attrs[i]` — only target entries that match the filter
/// are included in the next BFS wave.  It is NOT used as a filter to read
/// attributes from the current entry; the source entry is always read with
/// `(objectClass=*)`.
fn fn_deref_rf(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 3 || args.len() % 2 == 0 {
        log_error_fn!(ErrorLevel::Plugin, "format_deref_rf",
            "requires odd number of arguments >= 3");
        return Err(ExpandError::Invalid);
    }

    let n_links = (args.len() + 1) / 2;
    let start_dn = ctx.entry.get_sdnref().to_dn_string();

    let mut current: Vec<String> = vec![start_dn.clone()];
    let mut visited: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    visited.insert(start_dn.to_ascii_lowercase());

    let mut results: Vec<String> = Vec::new();

    for i in 0..n_links {
        let attr    = &args[i * 2];
        // The filter at args[i*2+1] applies to TARGET entries found at hop i,
        // deciding whether to include them in the next BFS wave.
        let target_filter = if i < n_links - 1 { args[i * 2 + 1].as_str() } else { "" };
        let is_last = i == n_links - 1;
        let mut next: Vec<String> = Vec::new();

        let mut j = 0;
        while j < current.len() {
            let dn_str = current[j].clone();
            j += 1;

            if let Ok(sdn) = Sdn::try_from(dn_str.as_str()) {
                if is_dn_excluded(&sdn, ctx.restrict_subtrees, ctx.ignore_subtrees) {
                    continue;
                }
                let ta = attr.clone();
                let mut values: Vec<String> = Vec::new();
                // Read the attribute from the current entry with no per-hop filter.
                if let Err(e) = Search::for_each(
                    &sdn,
                    SearchScope::Base,
                    "(objectClass=*)",
                    ctx.plugin_id,
                    |entry| values.extend(entry.get_attr_strings(&ta)),
                ) {
                    log_error_fn!(ErrorLevel::Error, "format_deref_rf",
                        "search failed base={} attr={}: {:?}", dn_str, ta, e);
                }

                if is_last {
                    results.extend(values);
                } else {
                    for new_dn in values {
                        if let Ok(new_sdn) = Sdn::try_from(new_dn.as_str()) {
                            if is_dn_excluded(&new_sdn, ctx.restrict_subtrees, ctx.ignore_subtrees) {
                                continue;
                            }
                            // Apply the per-hop filter to the TARGET entry.
                            if !target_filter.is_empty() {
                                let mut entry_matches = false;
                                if let Err(e) = Search::for_each(
                                    &new_sdn,
                                    SearchScope::Base,
                                    target_filter,
                                    ctx.plugin_id,
                                    |_entry| { entry_matches = true; },
                                ) {
                                    log_error_fn!(ErrorLevel::Error, "format_deref_rf",
                                        "filter search failed base={} filter={}: {:?}", new_dn, target_filter, e);
                                }
                                if !entry_matches {
                                    continue;
                                }
                            }
                        }
                        let norm = new_dn.to_ascii_lowercase();
                        if visited.insert(norm) {
                            current.push(new_dn.clone());
                            next.push(new_dn);
                        }
                    }
                }
            }
        }

        if !is_last {
            current = next;
        }
    }

    if results.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if results.len() == 1 {
        Ok(vec![Segment::Literal(results.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(results)])
    }
}

/// Resolve the search bases to use when looking for entries in the set
/// named `set_name`.
///
/// 1. If `set_name` matches the current context's set, return `ctx.bases`.
/// 2. Look up the set config via the global plugin STATE (same group, named set).
/// 3. Fall back to the parent of the current entry's DN (heuristic, works
///    when source entries are direct children of the search base).
fn resolve_set_bases(ctx: &FormatCtx<'_>, set_name: &str) -> Vec<Sdn> {
    if set_name == ctx.set {
        return ctx.bases.to_vec();
    }

    // Ask the global STATE for the bases of the named set within the same group.
    if let Some(bases) = crate::lookup_set_bases(ctx.group, set_name) {
        return bases;
    }

    // Fallback: use the parent of the current entry's DN as the search base.
    let current_dn = ctx.entry.get_sdnref().to_dn_string();
    if let Some(comma) = current_dn.find(',') {
        let parent = &current_dn[comma + 1..];
        if let Ok(sdn) = Sdn::try_from(parent) {
            return vec![sdn];
        }
    }
    Vec::new()
}

/// `referred("set", "ref_attr", "target_attr")` — reverse deref.
///
/// Find entries within the set's configured search bases that have the
/// current entry's DN stored in `ref_attr`, then return their `target_attr`
/// values.
fn fn_referred(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 3 {
        log_error_fn!(ErrorLevel::Plugin, "format_referred", "requires 3 arguments");
        return Err(ExpandError::Invalid);
    }
    let set_name  = &args[0];
    let ref_attr  = &args[1];
    let target_attr = &args[2];

    let current_dn = ctx.entry.get_sdnref().to_dn_string();
    let escaped_dn = escape_for_filter(&current_dn);
    let filter = format!("({}={})", ref_attr, escaped_dn);

    let bases = resolve_set_bases(ctx, set_name);
    let mut results: Vec<String> = Vec::new();

    for base in &bases {
        let ta = target_attr.clone();
        if let Err(e) = Search::for_each(
            base,
            SearchScope::Subtree,
            &filter,
            ctx.plugin_id,
            |entry| results.extend(entry.get_attr_strings(&ta)),
        ) {
            log_error_fn!(ErrorLevel::Error, "format_referred",
                "search failed base={} filter={}: {:?}", base.to_dn_string(), filter, e);
        }
    }

    if results.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if results.len() == 1 {
        Ok(vec![Segment::Literal(results.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(results)])
    }
}

/// `referred_r("set", "ref_attr", "target_attr")` — recursive reverse deref.
///
/// BFS version of `referred`: starting from the current entry, repeatedly
/// finds entries in `set`'s search base that point back via `ref_attr`, then
/// collects `target_attr` from every found entry.  Newly found entries are
/// also used as the pivot for the next BFS wave, so transitive reverse links
/// are followed.
///
/// The multi-hop form `referred_r("s1","r1","s2","r2",...,"target")` is also
/// supported; it requires an odd number of arguments ≥ 3.
fn fn_referred_r(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 3 || args.len() % 2 == 0 {
        log_error_fn!(ErrorLevel::Plugin, "format_referred_r",
            "requires odd number of arguments >= 3");
        return Err(ExpandError::Invalid);
    }

    let n_links = (args.len() + 1) / 2;
    let target_attr = args.last().unwrap().clone();

    // BFS: current_entries starts with just the current source entry's DN.
    let current_dn = ctx.entry.get_sdnref().to_dn_string();
    let mut current_entries: Vec<String> = vec![current_dn.clone()];
    let mut visited: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    visited.insert(current_dn.to_ascii_lowercase());

    let mut results: Vec<String> = Vec::new();

    for i in 0..(n_links - 1) {
        let ref_attr  = args[i * 2 + 1].clone();
        let set_name  = &args[i * 2];
        let bases     = resolve_set_bases(ctx, set_name);

        if bases.is_empty() {
            continue;
        }

        // BFS wave: `current_entries` may grow as new referring entries are
        // discovered, matching the C format_referred_r recursion behaviour.
        let mut j = 0;
        while j < current_entries.len() {
            let entry_dn = current_entries[j].clone();
            j += 1;

            let escaped = escape_for_filter(&entry_dn);
            let filter  = format!("({}={})", ref_attr, escaped);

            for base in &bases {
                let ta = target_attr.clone();
                let mut found_dns: Vec<String> = Vec::new();
                let mut found_vals: Vec<String> = Vec::new();
                if let Err(e) = Search::for_each(
                    base,
                    SearchScope::Subtree,
                    &filter,
                    ctx.plugin_id,
                    |entry| {
                        found_vals.extend(entry.get_attr_strings(&ta));
                        found_dns.push(entry.get_sdnref().to_dn_string());
                    },
                ) {
                    log_error_fn!(ErrorLevel::Error, "format_referred_r",
                        "search failed base={} filter={}: {:?}", base.to_dn_string(), filter, e);
                }
                results.extend(found_vals);
                for dn in found_dns {
                    let norm = dn.to_ascii_lowercase();
                    if visited.insert(norm) {
                        current_entries.push(dn);
                    }
                }
            }
        }
    }

    if results.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if results.len() == 1 {
        Ok(vec![Segment::Literal(results.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(results)])
    }
}

/// `collect("sep")` — concatenate all values from the expansion with separator.
///
/// Simplified: collects all values from each fmt argument, joins with separator.
fn fn_collect(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.is_empty() {
        log_error_fn!(ErrorLevel::Plugin, "format_collect", "requires at least one argument");
        return Err(ExpandError::Invalid);
    }
    let mut all: Vec<String> = Vec::new();
    for fmt in args {
        all.extend(format_get_data_set(ctx, fmt));
    }
    if all.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if all.len() == 1 {
        Ok(vec![Segment::Literal(all.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(all)])
    }
}

// Stubs for complex functions that are not fully implemented in this port.

/// `link("fmt1","def1","sep12","fmt2","def2","sep23","fmt3","def3",...,"fmtN","defN")`
///
/// Generalized pairwise zip of N sequences.  Arguments follow the pattern
/// `(fmt, default, sep)` repeating, with the last group having no trailing
/// separator: `fmt1, def1, sep1, fmt2, def2, sep2, ..., fmtN, defN`
/// (total `3N-1` args where N ≥ 1).
///
/// Evaluates each `fmtK` as a format expression and produces
/// `max(len1, len2, ..., lenN)` results.  Result `i` is:
///   `seq1[i-or-def1] + sep1 + seq2[i-or-def2] + sep2 + ... + seqN[i-or-defN]`
fn fn_link(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 2 {
        log_error_fn!(ErrorLevel::Plugin, "format_link",
            "requires at least 2 arguments (fmt, default)");
        return Err(ExpandError::Invalid);
    }

    // Parse groups: (fmt, default[, sep]) repeating.
    // Pattern: args[0]=fmt1, args[1]=def1, args[2]=sep12, args[3]=fmt2, ...
    // Each full group occupies 3 slots; the last group uses 2 slots.
    //
    // The C plugin evaluates BOTH the main format AND the pad/default format
    // upfront, storing the full result sequences. When the main sequence is
    // exhausted, it cycles through the pad sequence using modulo indexing.
    struct Group {
        seq: Vec<String>,
        pad: Vec<String>,   // pre-evaluated pad sequence (from default expr)
        pad_literal: String, // fallback literal if pad evaluates to empty
        sep: String,
    }

    let mut groups: Vec<Group> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let fmt = &args[i];
        let def_str = args.get(i + 1).map(String::as_str).unwrap_or("").to_owned();
        let sep = args.get(i + 2).map(String::as_str).unwrap_or("").to_owned();
        let seq = format_get_data_set(ctx, fmt);
        let pad = format_get_data_set(ctx, &def_str);
        groups.push(Group { seq, pad, pad_literal: def_str, sep });
        // Advance: if there are more groups, consume (fmt + def + sep) = 3 args.
        // The last group only has (fmt + def) = 2 args.
        i += if i + 3 < args.len() { 3 } else { 2 };
        // Stop if i would go out of bounds past the last group's def.
        if i >= args.len() && args.len() % 3 == 0 {
            // args.len() is a multiple of 3, which means there's a trailing sep
            // with no matching fmt; stop at what we have.
            break;
        }
    }

    let n = groups.iter().map(|g| g.seq.len()).max().unwrap_or(0);
    if n == 0 {
        return Err(ExpandError::NoValue);
    }

    let mut results: Vec<String> = Vec::with_capacity(n);
    for idx in 0..n {
        let mut row = String::new();
        for (gi, g) in groups.iter().enumerate() {
            let val = if let Some(actual) = g.seq.get(idx) {
                actual.clone()
            } else if !g.pad.is_empty() {
                // Cycle through the pre-evaluated pad sequence (C uses modulo).
                g.pad[idx % g.pad.len()].clone()
            } else {
                g.pad_literal.clone()
            };
            row.push_str(&val);
            // Append separator (empty for the last group).
            if gi + 1 < groups.len() {
                row.push_str(&g.sep);
            }
        }
        results.push(row);
    }

    if results.len() == 1 {
        Ok(vec![Segment::Literal(results.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(results)])
    }
}

/// `internal_sequence_number()` — return a monotonically increasing counter.
///
/// Each call increments a process-global atomic counter and returns its new
/// value as a `Literal` segment.  The result is always a `Literal` (not a
/// `Choice`) so that `format_get_data` does not silently discard it.
fn fn_internal_sequence_number(
    _ctx: &mut FormatCtx<'_>,
    _args: &[String],
) -> Result<Vec<Segment>, ExpandError> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQUENCE: AtomicU32 = AtomicU32::new(0);
    let n = SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
    // Must be Literal, not Choice: a single-element Choice causes
    // format_get_data to return None and silently drop the expansion.
    Ok(vec![Segment::Literal(n.to_string())])
}

/// `dribble_merge("max","sep","fmt1","fmt2",...)` — pack values into chunks.
///
/// Expands each fmt argument, then concatenates all resulting values with
/// `sep`, splitting into a new chunk whenever adding `sep` + the next value
/// would exceed `max` bytes.  Returns one attribute value per chunk.
///
/// This mirrors the C `format_dribble_merge` behaviour exactly: the condition
/// for starting a new chunk is `buf_used + value_len + sep_len > max`.
fn fn_dribble_merge(ctx: &mut FormatCtx<'_>, args: &[String]) -> Result<Vec<Segment>, ExpandError> {
    if args.len() < 2 {
        log_error_fn!(ErrorLevel::Plugin, "format_dribble_merge", "requires at least 2 arguments");
        return Err(ExpandError::Invalid);
    }
    let max: usize = match args[0].parse::<usize>() {
        Ok(n) if n > 0 => n,
        _ => {
            log_error_fn!(ErrorLevel::Plugin, "format_dribble_merge", "invalid or zero max size");
            return Err(ExpandError::Invalid);
        }
    };
    let sep = &args[1];
    let slen = sep.len();

    let mut chunks: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    let mut buf_used: usize = 0;
    let mut count_in_buf: usize = 0;

    for fmt in &args[2..] {
        let values = format_get_data_set(ctx, fmt);
        for val in values {
            let vlen = val.len();
            // Start a new chunk if uninitialized or if sep+val would overflow.
            if current.is_none() || buf_used + vlen + slen > max {
                if let Some(buf) = current.take() {
                    if buf_used > 0 {
                        chunks.push(buf);
                    }
                }
                current = Some(String::with_capacity(max));
                buf_used = 0;
                count_in_buf = 0;
            }
            if vlen > max {
                log_error_fn!(ErrorLevel::Plugin, "format_dribble_merge",
                    "value is too long ({} bytes, max {})", vlen, max);
                return Err(ExpandError::NoValue);
            }
            let buf = current.as_mut().unwrap();
            if count_in_buf > 0 {
                buf.push_str(sep);
                buf_used += slen;
            }
            buf.push_str(&val);
            buf_used += vlen;
            count_in_buf += 1;
        }
    }
    if buf_used > 0 {
        if let Some(buf) = current {
            chunks.push(buf);
        }
    }

    if chunks.is_empty() {
        return Err(ExpandError::NoValue);
    }
    if chunks.len() == 1 {
        Ok(vec![Segment::Literal(chunks.into_iter().next().unwrap())])
    } else {
        Ok(vec![Segment::Choice(chunks)])
    }
}

// ── Function dispatch ─────────────────────────────────────────────────────────

/// Dispatch a `%fname{args}` call to the corresponding handler function.
///
/// `fname` is the bare function name (e.g. `"merge"`, `"deref"`); `args_str`
/// is the raw argument string between `{` and `}`, which is split by
/// `parse_args` on commas outside nested braces.  Returns `Err(Invalid)` for
/// unknown function names after logging an error.
fn call_fn(
    ctx: &mut FormatCtx<'_>,
    fname: &str,
    args_str: &str,
) -> Result<Vec<Segment>, ExpandError> {
    let args = parse_args(args_str);
    match fname {
        "merge" => fn_merge(ctx, &args),
        "first" => fn_first(ctx, &args),
        "default" => fn_default(ctx, &args),
        "ifeq" => fn_ifeq(ctx, &args),
        "match" => fn_match(ctx, &args),
        "regmatch" => fn_regmatch(ctx, &args),
        "regmatchi" => fn_regmatchi(ctx, &args),
        "regsub" => fn_regsub(ctx, &args),
        "regsubi" => fn_regsubi(ctx, &args),
        "mmatch" => fn_mmatch(ctx, &args),
        "mregmatch" => fn_mregmatch(ctx, &args),
        "mregmatchi" => fn_mregmatchi(ctx, &args),
        "mregsub" => fn_mregsub(ctx, &args),
        "mregsubi" => fn_mregsubi(ctx, &args),
        "sort" => fn_sort(ctx, &args),
        "unique" => fn_unique(ctx, &args),
        "deref" => fn_deref(ctx, &args),
        "deref_f" => fn_deref_f(ctx, &args),
        "deref_r" => fn_deref_r(ctx, &args),
        "deref_rf" | "deref_fr" => fn_deref_rf(ctx, &args),
        "referred" => fn_referred(ctx, &args),
        "referred_r" => fn_referred_r(ctx, &args),
        "collect" => fn_collect(ctx, &args),
        "link" => fn_link(ctx, &args),
        "internal_sequence_number" => fn_internal_sequence_number(ctx, &args),
        "dribble_merge" => fn_dribble_merge(ctx, &args),
        other => {
            log_error_fn!(ErrorLevel::Plugin, "format_expand", "unknown function '{}'", other);
            Err(ExpandError::Invalid)
        }
    }
}

// ── Core expansion engine ─────────────────────────────────────────────────────

/// Recursively expand `fmt` into a `Vec<Segment>`.
///
/// Scans the format string byte-by-byte.  Plain text is accumulated into a
/// `Segment::Literal`.  A `%{attr}` token expands to the attribute's values
/// (a `Segment::Literal` for single-valued attributes, `Segment::Choice` for
/// multi-valued ones).  A `%fname{args}` token is dispatched through
/// [`call_fn`].  The percent-escape `%%` produces a literal `%`.
///
/// Returns `Err(NoValue)` when a required attribute is absent, and
/// `Err(Invalid)` for malformed format strings (e.g. unmatched braces,
/// unknown function names).
fn expand(ctx: &mut FormatCtx<'_>, fmt: &str) -> Result<Vec<Segment>, ExpandError> {
    let bytes = fmt.as_bytes();
    let mut segments: Vec<Segment> = Vec::new();
    let mut literal = String::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'%' {
            literal.push(bytes[i] as char);
            i += 1;
            continue;
        }

        // bytes[i] == '%'
        if i + 1 >= bytes.len() {
            // Trailing '%' — treat as literal.
            literal.push('%');
            i += 1;
            continue;
        }

        match bytes[i + 1] {
            b'%' => {
                // %% → literal %
                literal.push('%');
                i += 2;
            }
            b'{' => {
                // %{expr} — simple attribute expression.
                let rest = &bytes[i + 1..]; // starts with '{'
                match format_find_closer((b'{', b'}'), rest) {
                    None => {
                        log_error_fn!(ErrorLevel::Plugin, "format_expand", "no closing brace in '{}'", fmt);
                        return Err(ExpandError::Invalid);
                    }
                    Some(close_off) => {
                        // rest[0] = '{', rest[close_off] = '}'
                        let expr_bytes = &rest[1..close_off];
                        let expr = std::str::from_utf8(expr_bytes).map_err(|_| ExpandError::Invalid)?;
                        // Flush literal collected so far.
                        if !literal.is_empty() {
                            segments.push(Segment::Literal(std::mem::take(&mut literal)));
                        }
                        let sub_segs = expand_simple(ctx, expr)?;
                        segments.extend(sub_segs);
                        // Advance past '%' + '{' + expr + '}'
                        i += 1 + close_off + 1;
                    }
                }
            }
            _ => {
                // %funcname{args} or %funcname(args)
                let rest = &bytes[i + 1..]; // everything after '%'
                // Find the opening '{' or '('
                let open_off = rest.iter().position(|&b| b == b'{' || b == b'(');
                match open_off {
                    None => {
                        log_error_fn!(ErrorLevel::Plugin, "format_expand", "bad function invocation in '{}'", fmt);
                        return Err(ExpandError::Invalid);
                    }
                    Some(open) => {
                        let opener = rest[open];
                        let closer = if opener == b'{' { b'}' } else { b')' };
                        let fname_bytes = &rest[..open];
                        let fname = std::str::from_utf8(fname_bytes).map_err(|_| ExpandError::Invalid)?;
                        let after_open = &rest[open..]; // starts with opener
                        match format_find_closer((opener, closer), after_open) {
                            None => {
                                log_error_fn!(ErrorLevel::Plugin, "format_expand", "no closing delimiter for function '{}' in '{}'", fname, fmt);
                                return Err(ExpandError::Invalid);
                            }
                            Some(close_off) => {
                                // after_open[0] = opener, after_open[close_off] = closer
                                let args_bytes = &after_open[1..close_off];
                                let args_str = std::str::from_utf8(args_bytes).map_err(|_| ExpandError::Invalid)?;
                                // Flush literal.
                                if !literal.is_empty() {
                                    segments.push(Segment::Literal(std::mem::take(&mut literal)));
                                }
                                let sub_segs = call_fn(ctx, fname, args_str)?;
                                segments.extend(sub_segs);
                                // Advance: '%' + fname + opener + args + closer
                                i += 1 + open + close_off + 1;
                            }
                        }
                    }
                }
            }
        }
    }

    if !literal.is_empty() {
        segments.push(Segment::Literal(literal));
    }
    Ok(segments)
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_for_filter_plain() {
        assert_eq!(escape_for_filter("hello"), "hello");
    }

    #[test]
    fn escape_for_filter_special_chars() {
        assert_eq!(escape_for_filter("a*b"), "a\\2ab");
        assert_eq!(escape_for_filter("(cn=foo)"), "\\28cn=foo\\29");
        assert_eq!(escape_for_filter("back\\slash"), "back\\5cslash");
    }

    #[test]
    fn escape_for_filter_dn() {
        let dn = "cn=John (Smith),dc=example,dc=com";
        let escaped = escape_for_filter(dn);
        assert!(escaped.contains("\\28"));
        assert!(escaped.contains("\\29"));
    }

    #[test]
    fn parse_args_basic() {
        let args = parse_args(r#""sep", "fmt1", "fmt2""#);
        assert_eq!(args, vec!["sep", "fmt1", "fmt2"]);
    }

    #[test]
    fn parse_args_empty() {
        let args = parse_args("");
        assert!(args.is_empty());
    }

    #[test]
    fn parse_args_escaped_quote() {
        let args = parse_args(r#""he said \"hi\"""#);
        assert_eq!(args, vec![r#"he said "hi""#]);
    }

    #[test]
    fn segments_first_literal() {
        let segs = vec![Segment::Literal("hello".to_owned())];
        assert_eq!(segments_first(&segs), "hello");
    }

    #[test]
    fn segments_first_choice() {
        let segs = vec![Segment::Choice(vec!["a".to_owned(), "b".to_owned()])];
        assert_eq!(segments_first(&segs), "a");
    }

    #[test]
    fn segments_all_cartesian() {
        let segs = vec![
            Segment::Choice(vec!["a".to_owned(), "b".to_owned()]),
            Segment::Literal("-".to_owned()),
            Segment::Choice(vec!["1".to_owned(), "2".to_owned()]),
        ];
        let mut all = segments_all(&segs);
        all.sort();
        assert_eq!(all, vec!["a-1", "a-2", "b-1", "b-2"]);
    }

    #[test]
    fn segments_all_pure_literal() {
        let segs = vec![Segment::Literal("fixed".to_owned())];
        assert_eq!(segments_all(&segs), vec!["fixed"]);
    }

    #[test]
    fn contains_disallowed_empty() {
        assert!(!contains_disallowed("hello", ""));
    }

    #[test]
    fn contains_disallowed_newline_escape() {
        // disallowed = "\n" means the actual newline character.
        assert!(contains_disallowed("hel\nlo", "\\n"));
        assert!(!contains_disallowed("hello", "\\n"));
    }

    #[test]
    fn contains_disallowed_tab_escape() {
        assert!(contains_disallowed("hel\tlo", "\\t"));
        assert!(!contains_disallowed("hello", "\\t"));
    }

    #[test]
    fn format_find_closer_basic() {
        // "{hello}" — closer is at index 6
        let s = b"{hello}";
        assert_eq!(format_find_closer((b'{', b'}'), s), Some(6));
    }

    #[test]
    fn format_find_closer_nested() {
        let s = b"{{inner}}";
        assert_eq!(format_find_closer((b'{', b'}'), s), Some(8));
    }

    #[test]
    fn format_find_closer_in_quotes() {
        // Closer inside quotes should not count.
        let s = b"{\"}\"}";
        assert_eq!(format_find_closer((b'{', b'}'), s), Some(4));
    }

    #[test]
    fn format_find_closer_none() {
        let s = b"{unclosed";
        assert_eq!(format_find_closer((b'{', b'}'), s), None);
    }

    #[test]
    fn regex_sub_basic() {
        let result = regex_sub("^(.*)$", "hello", "%1", false);
        assert_eq!(result, Some("hello".to_owned()));
    }

    #[test]
    fn regex_sub_no_match() {
        let result = regex_sub("^\\d+$", "hello", "%0", false);
        assert_eq!(result, None);
    }

    #[test]
    fn regex_sub_percent_escape() {
        let result = regex_sub(".*", "x", "%%literal%%", false);
        assert_eq!(result, Some("%literal%".to_owned()));
    }

    #[test]
    fn regex_match_basic() {
        assert!(regex_match("hello", "hello", false));
        assert!(!regex_match("hello", "world", false));
    }

    #[test]
    fn regex_match_icase() {
        assert!(regex_match("HELLO", "hello", true));
        assert!(!regex_match("HELLO", "hello", false));
    }
}
