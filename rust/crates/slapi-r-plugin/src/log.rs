//! SLAPI logging: [`log_error()`] function and [`ErrorLevel`] enum.
//!
//! Use the [`crate::log_error!`] macro rather than calling
//! [`log_error()`] directly — the macro fills in the subsystem name
//! automatically from the calling crate's name.
//!
//! ```rust,ignore
//! log_error!(ErrorLevel::Notice, "plugin started realm={}", realm);
//! log_error!(ErrorLevel::Warning, "missing attr: {}", attr);
//! log_error!(ErrorLevel::Error,   "search failed: {:?}", err);
//! ```
//!
//! [`log_error!`]: crate::log_error

use std::ffi::CString;
use std::os::raw::c_char;

use crate::constants;
use crate::error::LoggingError;

extern "C" {
    /// Write a log message via the DS logging subsystem.
    ///
    /// `level` is one of the `SLAPI_LOG_*` integer constants (use
    /// [`ErrorLevel`] for a type-safe representation).  `system` is the
    /// plugin or subsystem name; `message` is the free-text log message.
    /// Returns `LDAP_SUCCESS` (0) on success.
    fn slapi_log_error(level: i32, system: *const c_char, message: *const c_char) -> i32;
}

/// Write a log message to the DS error log at the given level.
///
/// Converts `subsystem` and `message` to `CString`s, then calls
/// `slapi_log_error`.
///
/// The [`log_error!`] macro is the preferred interface; it handles subsystem
/// naming and string formatting automatically.
///
/// # Errors
///
/// - `Err(LoggingError::CString(description))` if either string contains an
///   interior NUL byte.
/// - `Err(LoggingError::Unknown)` if `slapi_log_error` returns non-zero.
///
/// [`log_error!`]: crate::log_error
pub fn log_error(
    level: ErrorLevel,
    subsystem: String,
    message: String,
) -> Result<(), LoggingError> {
    let c_subsystem = CString::new(subsystem)
        .map_err(|e| LoggingError::CString(format!("failed to convert subsystem -> {e:?}")))?;
    let c_message = CString::new(message)
        .map_err(|e| LoggingError::CString(format!("failed to convert message -> {e:?}")))?;

    match unsafe { slapi_log_error(level as i32, c_subsystem.as_ptr(), c_message.as_ptr()) } {
        constants::LDAP_SUCCESS => Ok(()),
        _ => Err(LoggingError::Unknown),
    }
}

/// Log level for DS error-log messages.
///
/// Variants correspond to `SLAPI_LOG_*` constants in `slapi-plugin.h`.
/// Values must match those constants exactly.
///
/// This is a safe rust representation of the values from slapi-plugin.h
/// such as `SLAPI_LOG_FATAL`, `SLAPI_LOG_TRACE`, `SLAPI_LOG_*` ... These values
/// must match their counterparts in slapi-plugin.h.
#[repr(i32)]
#[derive(Debug)]
pub enum ErrorLevel {
    /// `SLAPI_LOG_FATAL` (0) — always logged.  Being deprecated in favour of
    /// the syslog-style levels below.
    Fatal = 0,
    /// `SLAPI_LOG_TRACE` (1) — detailed trace messages.
    Trace = 1,
    /// `SLAPI_LOG_PACKETS` (2) — packet-level tracing.
    Packets = 2,
    /// `SLAPI_LOG_ARGS` (3) — argument tracing.
    Args = 3,
    /// `SLAPI_LOG_CONNS` (4) — connection tracking.
    Conns = 4,
    /// `SLAPI_LOG_BER` (5) — BER parsing.
    Ber = 5,
    /// `SLAPI_LOG_FILTER` (6) — filter processing.
    Filter = 6,
    /// `SLAPI_LOG_CONFIG` (7) — configuration processing.
    Config = 7,
    /// `SLAPI_LOG_ACL` (8) — access control decisions.
    Acl = 8,
    /// `SLAPI_LOG_SHELL` (9) — shell plugin messages.
    Shell = 9,
    /// `SLAPI_LOG_PARSE` (10) — parse-level tracing.
    Parse = 10,
    /// `SLAPI_LOG_HOUSE` (11) — housekeeping messages.
    House = 11,
    /// `SLAPI_LOG_REPL` (12) — detailed replication information.
    Repl = 12,
    /// `SLAPI_LOG_CACHE` (13) — cache management.
    Cache = 13,
    /// `SLAPI_LOG_PLUGIN` (14) — detailed plugin operations.
    Plugin = 14,
    /// `SLAPI_LOG_TIMING` (15) — timing / performance information.
    Timing = 15,
    /// `SLAPI_LOG_BACKLDBM` (16) — backend (ldbm) information.
    BackLDBM = 16,
    /// `SLAPI_LOG_ACLSUMMARY` (17) — ACL summary information.
    AclSummary = 17,
    /// `SLAPI_LOG_PWDPOLICY` (18) — password policy events.
    PwdPolicy = 18,
    /// `SLAPI_LOG_EMERG` (19) — emergency: server is about to crash.
    Emerg = 19,
    /// `SLAPI_LOG_ALERT` (20) — alert: urgent action required.
    Alert = 20,
    /// `SLAPI_LOG_CRIT` (21) — critical: serious error, admin should intervene.
    Crit = 21,
    /// `SLAPI_LOG_ERR` (22) — error: non-fatal failure, possibly misconfiguration.
    Error = 22,
    /// `SLAPI_LOG_WARNING` (23) — warning: minor issue worth investigating.
    Warning = 23,
    /// `SLAPI_LOG_NOTICE` (24) — notice: normal but significant event (e.g. startup).
    Notice = 24,
    /// `SLAPI_LOG_INFO` (25) — informational: useful operational status.
    Info = 25,
    /// `SLAPI_LOG_DEBUG` (26) — debug: verbose debugging output.
    Debug = 26,
}
