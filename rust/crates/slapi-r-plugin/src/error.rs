//! Error and status types used throughout the plugin API.
//!
//! Three disjoint error enums cover different layers of the stack:
//!
//! | Type | Layer |
//! |------|-------|
//! | [`PluginError`] | Returned by hook methods and lifecycle methods. |
//! | [`LDAPError`] | Returned by internal search and modify operations. |
//! | [`RPluginError`] | Internal binding errors (e.g. unknown filter type). |
//!
//! [`DseCallbackStatus`] and [`LoggingError`] cover specialised subsystems.

// use std::convert::TryFrom;

/// Errors internal to the `slapi_r_plugin` binding layer itself.
///
/// These are not LDAP errors and are not returned to LDAP clients.
/// They signal problems within the Rust binding code (e.g. an
/// unrecognised filter type discriminant passed across the FFI boundary).
#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum RPluginError {
    /// An unexpected condition with no more specific variant.
    Unknown = 500,
    /// A binding code path that has not yet been implemented.
    Unimplemented = 501,
    /// A filter type discriminant value that is not recognised by [`FilterType`].
    ///
    /// [`FilterType`]: crate::constants::FilterType
    FilterType = 502,
}

/// Errors returned by [`SlapiPlugin3`] hook methods and lifecycle functions.
///
/// Hook methods return `Result<(), PluginError>`.  The [`slapi_r_plugin_hooks!`]
/// macro converts `Err(_)` to `SLAPI_PLUGIN_FAILURE` (-1) before returning to
/// DS.  Use [`PblockRef::reject`] / [`PblockRef::reject_unwilling`] /
/// [`PblockRef::reject_constraint`] to set a specific LDAP result code *and*
/// return `Err(PluginError::GenericFailure)` in one call.
///
/// [`SlapiPlugin3`]: crate::plugin::SlapiPlugin3
/// [`slapi_r_plugin_hooks!`]: crate::macros
/// [`PblockRef::reject`]: crate::pblock::PblockRef::reject
/// [`PblockRef::reject_unwilling`]: crate::pblock::PblockRef::reject_unwilling
/// [`PblockRef::reject_constraint`]: crate::pblock::PblockRef::reject_constraint
#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum PluginError {
    /// Generic hook failure; returned by the `reject*` helpers.
    GenericFailure = -1,
    /// An unexpected condition with no more specific variant.
    Unknown = 1000,
    /// A hook or method that has not been implemented.
    ///
    /// All hook defaults in [`SlapiPlugin3`] return this to prevent silent
    /// no-ops when a plugin forgets to override a guard method.
    ///
    /// [`SlapiPlugin3`]: crate::plugin::SlapiPlugin3
    Unimplemented = 1001,
    /// A pblock get or set operation failed.
    Pblock = 1002,
    /// A BER value could not be converted to a UTF-8 string.
    BervalString = 1003,
    /// A value failed schema syntax validation.
    InvalidSyntax = 1004,
    /// A filter string contains an interior NUL or is otherwise invalid.
    InvalidFilter = 1005,
    /// A backend transaction operation failed.
    TxnFailure = 1006,
    /// A required value was absent.
    MissingValue = 1007,
    /// A string-to-integer conversion failed.
    InvalidStrToInt = 1008,
    /// A base64 decode operation failed.
    InvalidBase64 = 1009,
    /// An OpenSSL operation failed.
    OpenSSL = 1010,
    /// A string formatting operation failed.
    Format = 1011,
    /// A `Mutex` or `RwLock` was poisoned.
    LockError = 1012,
    /// Plugin configuration is missing or invalid (e.g. malformed base DN).
    InvalidConfiguration = 1013,
}

impl std::fmt::Display for PluginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PluginError {}

/// LDAP result codes returned by internal search and modify operations.
///
/// DS returns integer result codes; this enum covers the subset that the
/// binding layer maps explicitly.  All other codes map to [`LDAPError::Unknown`].
///
/// Implements `From<i32>` for conversion from raw SLAPI result codes.
#[derive(Debug)]
#[repr(i32)]
pub enum LDAPError {
    /// `LDAP_SUCCESS` (0) — operation completed successfully.
    Success = 0,
    /// `LDAP_OPERATIONS_ERROR` (1) — a generic server-side failure.
    Operation = 1,
    /// `LDAP_OBJECT_CLASS_VIOLATION` (65) — the entry violates schema.
    ObjectClassViolation = 65,
    /// `LDAP_UNWILLING_TO_PERFORM` (53) — the server refuses to perform the operation.
    UnwillingToPerform = 53,
    /// `LDAP_OTHER` (80) — an unclassified error.
    Other = 80,
    /// Any result code not explicitly listed above.
    Unknown = 999,
}

impl From<i32> for LDAPError {
    fn from(value: i32) -> Self {
        match value {
            0 => LDAPError::Success,
            1 => LDAPError::Operation,
            53 => LDAPError::UnwillingToPerform,
            65 => LDAPError::ObjectClassViolation,
            80 => LDAPError::Other,
            _ => LDAPError::Unknown,
        }
    }
}

// if we make debug impl, we can use this.
// errmsg = ldap_err2string(result);

/// Return status for DSE (Directory Server Entry) callbacks.
///
/// Returned by callbacks registered via the DSE callback mechanism to tell DS
/// whether to apply or reject a configuration change.
#[derive(Debug)]
#[repr(i32)]
pub enum DseCallbackStatus {
    /// Do not apply the change (veto it).
    DoNotApply = 0,
    /// Apply the change successfully.
    Ok = 1,
    /// The callback encountered an error; DS should reject the change.
    Error = -1,
}

/// Errors from the [`log_error`] logging function.
///
/// [`log_error`]: crate::log::log_error
#[derive(Debug)]
pub enum LoggingError {
    /// An unknown logging failure.
    Unknown,
    /// The subsystem or message string contained an interior NUL and could not
    /// be converted to a `CString`.  The inner `String` describes which string
    /// caused the problem.
    CString(String),
}
