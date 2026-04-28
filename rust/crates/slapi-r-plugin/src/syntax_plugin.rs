//! Syntax plugin and matching-rule trait interfaces.
//!
//! Plugin crates that implement attribute syntax validation or LDAP matching
//! rules implement one or more of the traits in this module:
//!
//! | Trait | Purpose |
//! |-------|---------|
//! | [`SlapiSyntaxPlugin1`] | Attribute syntax validation + equality matching rule |
//! | [`SlapiOrdMr`] | Ordering matching rule (extends `SlapiSyntaxPlugin1`) |
//! | [`SlapiSubMr`] | Substring matching rule (extends `SlapiSyntaxPlugin1`) |
//!
//! Use [`matchingrule_register`] to register the matching rule with DS
//! during `plugin_init`.

use crate::ber::BerValRef;
// use crate::constants::FilterType;
use crate::charray::Charray;
use crate::error::PluginError;
use crate::pblock::PblockRef;
use crate::value::{ValueArray, ValueArrayRef};
use std::cmp::Ordering;
use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

// need a call to slapi_register_plugin_ext

extern "C" {
    /// Register a matching rule descriptor with DS.
    ///
    /// `mr` is a pointer to a `slapi_matchingRuleEntry` struct whose fields
    /// describe the OID, name, description, syntax, and compatible syntaxes of
    /// the matching rule.  DS copies the data; the struct may be freed after
    /// the call returns.  Returns 0 on success.
    fn slapi_matchingrule_register(mr: *const slapi_matchingRuleEntry) -> i32;
}

/// The `Slapi_MatchingRuleEntry` C struct layout used by `slapi_matchingrule_register`.
///
/// All string fields must be null-terminated C strings valid for the duration
/// of the `slapi_matchingrule_register` call.  DS copies the data internally.
#[repr(C)]
struct slapi_matchingRuleEntry {
    /// OID of the matching rule.
    mr_oid: *const c_char,
    /// OID alias (unused; always null).
    _mr_oidalias: *const c_char,
    /// Human-readable name of the matching rule.
    mr_name: *const c_char,
    /// Human-readable description of the matching rule.
    mr_desc: *const c_char,
    /// OID of the syntax this matching rule applies to.
    mr_syntax: *const c_char,
    /// Obsolete flag (unused; always 0).
    _mr_obsolete: i32, // unused
    /// Null-terminated array of compatible syntax OIDs.
    mr_compat_syntax: *const *const c_char,
}

// oid - the oid of the matching rule
/// Register a matching rule with the directory server.
///
/// Builds a `slapi_matchingRuleEntry` from the provided parameters, all of
/// which must be valid UTF-8 without interior NUL bytes, and calls
/// `slapi_matchingrule_register`.
///
/// - `oid` — OID of the matching rule (e.g. `"2.5.13.2"`).
/// - `name` — human-readable name (e.g. `"caseIgnoreMatch"`).
/// - `desc` — human-readable description.
/// - `syntax` — OID of the attribute syntax this rule applies to.
/// - `compat_syntax` — list of additional compatible syntax OIDs; may be empty.
///
/// Returns 0 on success; non-zero on failure.
///
/// # Panics
///
/// Panics if any string argument contains an interior NUL byte.
///
/// # Safety
/// Calls into the SLAPI C library; all string arguments must be valid UTF-8
/// and must not contain interior null bytes.
#[must_use]
pub unsafe fn matchingrule_register(
    oid: &str,
    name: &str,
    desc: &str,
    syntax: &str,
    compat_syntax: &[&str],
) -> i32 {
    // Make everything CStrings that live long enough.

    let oid_cs = CString::new(oid).expect("invalid oid");
    let name_cs = CString::new(name).expect("invalid name");
    let desc_cs = CString::new(desc).expect("invalid desc");
    let syntax_cs = CString::new(syntax).expect("invalid syntax");

    // We have to do this so the cstrings live long enough.
    let compat_syntax_ca = Charray::new(compat_syntax).expect("invalid compat_syntax");

    let new_mr = slapi_matchingRuleEntry {
        mr_oid: oid_cs.as_ptr(),
        _mr_oidalias: ptr::null(),
        mr_name: name_cs.as_ptr(),
        mr_desc: desc_cs.as_ptr(),
        mr_syntax: syntax_cs.as_ptr(),
        _mr_obsolete: 0,
        mr_compat_syntax: compat_syntax_ca.as_ptr(),
    };

    let new_mr_ptr = std::ptr::addr_of!(new_mr);
    slapi_matchingrule_register(new_mr_ptr)
}

/// Attribute syntax plugin interface.
///
/// Implement this trait to register a custom attribute syntax with DS.
/// Also provides the equality matching rule for the syntax.
///
/// The [`slapi_r_plugin_hooks!`] macro registers the syntax plugin functions
/// and the equality matching rule during init.
///
/// [`slapi_r_plugin_hooks!`]: crate::macros
pub trait SlapiSyntaxPlugin1 {
    /// Return the OID of the attribute syntax (e.g. `"1.3.6.1.4.1.1466.115.121.1.15"`).
    fn attr_oid() -> &'static str;

    /// Return a list of compatible / alias syntax OIDs.
    fn attr_compat_oids() -> Vec<&'static str>;

    /// Return the list of attribute type names this syntax is registered under.
    fn attr_supported_names() -> Vec<&'static str>;

    /// Validate a single BER value against this syntax.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError::InvalidSyntax)` (or any other [`PluginError`])
    /// if the value does not conform to this syntax.
    fn syntax_validate(bval: &BerValRef) -> Result<(), PluginError>;

    /// Return the OID of the equality matching rule for this syntax.
    fn eq_mr_oid() -> &'static str;

    /// Return the human-readable name of the equality matching rule.
    fn eq_mr_name() -> &'static str;

    /// Return a human-readable description of the equality matching rule.
    fn eq_mr_desc() -> &'static str;

    /// Return the list of names under which the equality matching rule is registered.
    fn eq_mr_supported_names() -> Vec<&'static str>;

    /// Test whether the filter value `bval_filter` matches any value in `vals`.
    ///
    /// Returns `Ok(true)` on match, `Ok(false)` if no value matches.
    /// The default returns `Ok(false)`.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError)` if matching fails.
    fn filter_ava_eq(
        _pb: &mut PblockRef,
        _bval_filter: &BerValRef,
        _vals: &ValueArrayRef,
    ) -> Result<bool, PluginError> {
        Ok(false)
    }

    /// Convert attribute values to index keys for the equality matching rule.
    ///
    /// Called during indexing; returns a [`ValueArray`] of index keys derived
    /// from `vals`.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError)` if index key generation fails.
    fn eq_mr_filter_values2keys(
        _pb: &mut PblockRef,
        _vals: &ValueArrayRef,
    ) -> Result<ValueArray, PluginError>;
}

/// Ordering matching rule extension for a syntax plugin.
///
/// Extend [`SlapiSyntaxPlugin1`] with this trait to also register an ordering
/// (`<=`, `>=`) matching rule.  All methods default to `panic!` to make it
/// obvious when they are required but not implemented.
pub trait SlapiOrdMr: SlapiSyntaxPlugin1 {
    /// Return the OID of the ordering matching rule, or `None` to skip.
    #[must_use]
    fn ord_mr_oid() -> Option<&'static str> {
        None
    }

    /// Return the human-readable name of the ordering matching rule.
    #[must_use]
    fn ord_mr_name() -> &'static str {
        panic!("Unimplemented ord_mr_name for SlapiOrdMr")
    }

    /// Return a human-readable description of the ordering matching rule.
    #[must_use]
    fn ord_mr_desc() -> &'static str {
        panic!("Unimplemented ord_mr_desc for SlapiOrdMr")
    }

    /// Return the list of names under which the ordering matching rule is registered.
    #[must_use]
    fn ord_mr_supported_names() -> Vec<&'static str> {
        panic!("Unimplemented ord_mr_supported_names for SlapiOrdMr")
    }

    /// Test the ordering relationship between `bval_filter` and entries in `vals`.
    ///
    /// Returns `Ok(Some(ordering))` if the filter matches or `Ok(None)` to
    /// indicate no ordering match.  The default returns `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns `Err(PluginError)` if ordering evaluation fails.
    fn filter_ava_ord(
        _pb: &mut PblockRef,
        _bval_filter: &BerValRef,
        _vals: &ValueArrayRef,
    ) -> Result<Option<Ordering>, PluginError> {
        Ok(None)
    }

    /// Compare two BER values for ordering purposes.
    ///
    /// Used by DS to sort index keys.  The default panics.
    #[must_use]
    fn filter_compare(_a: &BerValRef, _b: &BerValRef) -> Ordering {
        panic!("Unimplemented filter_compare")
    }
}

/// Substring matching rule extension for a syntax plugin.
///
/// Extend [`SlapiSyntaxPlugin1`] with this trait to also register a substring
/// (`*foo*`) matching rule.  All methods default to `panic!` to make it
/// obvious when they are required but not implemented.
pub trait SlapiSubMr: SlapiSyntaxPlugin1 {
    /// Return the OID of the substring matching rule, or `None` to skip.
    #[must_use]
    fn sub_mr_oid() -> Option<&'static str> {
        None
    }

    /// Return the human-readable name of the substring matching rule.
    #[must_use]
    fn sub_mr_name() -> &'static str {
        panic!("Unimplemented sub_mr_name for SlapiSubMr")
    }

    /// Return a human-readable description of the substring matching rule.
    #[must_use]
    fn sub_mr_desc() -> &'static str {
        panic!("Unimplemented sub_mr_desc for SlapiSubMr")
    }

    /// Return the list of names under which the substring matching rule is registered.
    #[must_use]
    fn sub_mr_supported_names() -> Vec<&'static str> {
        panic!("Unimplemented sub_mr_supported_names for SlapiSubMr")
    }
}
