// SPDX-License-Identifier: GPL-2.0-or-later
//! PAM authentication for the schema compatibility plugin.
//!
//! Ported from `back-sch-pam.c`.  The single public entry point is
//! [`do_pam_auth`], which verifies a password against the `ldapserver` PAM
//! service and returns an LDAP result code.

use std::ffi::{CStr, CString};
use std::ptr;

use libc::{c_char, c_int, c_void};

use slapi_r_plugin::log::{log_error, ErrorLevel};

// ── PAM constants (Linux-PAM / glibc) ────────────────────────────────────────

const PAM_SUCCESS: c_int = 0;
const PAM_BUF_ERR: c_int = 5;
const PAM_PERM_DENIED: c_int = 6;
const PAM_AUTH_ERR: c_int = 7;
const PAM_USER_UNKNOWN: c_int = 10;
const PAM_MAXTRIES: c_int = 11;
const PAM_NEW_AUTHTOK_REQD: c_int = 12;
const PAM_ACCT_EXPIRED: c_int = 13;
const PAM_SILENT: c_int = 0x8000;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;

// ── LDAP result codes ─────────────────────────────────────────────────────────

const LDAP_SUCCESS: i32 = 0;
const LDAP_NO_SUCH_OBJECT: i32 = 32;
const LDAP_CONSTRAINT_VIOLATION: i32 = 19;
const LDAP_INVALID_CREDENTIALS: i32 = 49;
const LDAP_UNWILLING_TO_PERFORM: i32 = 53;
const LDAP_OPERATIONS_ERROR: i32 = 1;

// ── PAM service ───────────────────────────────────────────────────────────────

const DEFAULT_PAM_SERVICE: &CStr = c"ldapserver";

// ── PAM structs ───────────────────────────────────────────────────────────────

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

#[repr(C)]
struct PamConv {
    conv: Option<
        unsafe extern "C" fn(
            num_msg: c_int,
            msg: *const *const PamMessage,
            resp: *mut *mut PamResponse,
            appdata_ptr: *mut c_void,
        ) -> c_int,
    >,
    appdata_ptr: *mut c_void,
}

// ── PAM FFI ───────────────────────────────────────────────────────────────────

extern "C" {
    fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        pamh: *mut *mut c_void,
    ) -> c_int;

    fn pam_authenticate(pamh: *mut c_void, flags: c_int) -> c_int;

    fn pam_acct_mgmt(pamh: *mut c_void, flags: c_int) -> c_int;

    fn pam_end(pamh: *mut c_void, pam_status: c_int) -> c_int;

    fn pam_strerror(pamh: *mut c_void, errnum: c_int) -> *const c_char;
}

// ── Conversation callback ─────────────────────────────────────────────────────

/// State passed through `appdata_ptr` to the PAM conversation callback.
struct ConvData {
    /// Password to use for authentication prompts (either echo or no-echo).
    password: CString,
}

unsafe extern "C" fn converse(
    num_msg: c_int,
    msg: *const *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut c_void,
) -> c_int {
    let data = &*(appdata_ptr.cast::<ConvData>());

    // PAM guarantees num_msg >= 1 when it calls the conversation function.
    let Ok(n) = usize::try_from(num_msg) else { return PAM_BUF_ERR };

    // SAFETY: `libc::calloc` returns zeroed memory or NULL.
    let responses = libc::calloc(n, std::mem::size_of::<PamResponse>()).cast::<PamResponse>();
    if responses.is_null() {
        return PAM_BUF_ERR;
    }

    for i in 0..n {
        let msg_ptr = *msg.add(i);
        if msg_ptr.is_null() {
            continue;
        }
        let style = (*msg_ptr).msg_style;
        if style == PAM_PROMPT_ECHO_OFF || style == PAM_PROMPT_ECHO_ON {
            let dup = libc::strdup(data.password.as_ptr());
            if dup.is_null() {
                // OOM: free all already-allocated response strings and bail.
                for j in 0..i {
                    libc::free((*responses.add(j)).resp.cast::<c_void>());
                }
                libc::free(responses.cast::<c_void>());
                return PAM_BUF_ERR;
            }
            (*responses.add(i)).resp = dup;
            (*responses.add(i)).resp_retcode = 0;
        }
    }

    *resp = responses;
    PAM_SUCCESS
}

// ── Error mapping ─────────────────────────────────────────────────────────────

fn map_pam_error(pam_rc: c_int) -> i32 {
    match pam_rc {
        r if r == PAM_SUCCESS => LDAP_SUCCESS,
        r if r == PAM_USER_UNKNOWN => LDAP_NO_SUCH_OBJECT,
        r if r == PAM_AUTH_ERR => LDAP_INVALID_CREDENTIALS,
        r if r == PAM_MAXTRIES => LDAP_CONSTRAINT_VIOLATION,
        r if r == PAM_PERM_DENIED => LDAP_UNWILLING_TO_PERFORM,
        r if r == PAM_NEW_AUTHTOK_REQD || r == PAM_ACCT_EXPIRED => LDAP_INVALID_CREDENTIALS,
        _ => LDAP_OPERATIONS_ERROR,
    }
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Authenticate `username` with `password` against the `ldapserver` PAM service.
///
/// Returns an LDAP result code: `LDAP_SUCCESS` (0) on success, or a failure
/// code drawn from [`map_pam_error`].  Returns `LDAP_OPERATIONS_ERROR` if
/// PAM cannot be started or the username contains an interior NUL byte.
pub fn do_pam_auth(username: &str, password: &str) -> i32 {
    let Ok(c_user) = CString::new(username) else {
        return LDAP_OPERATIONS_ERROR;
    };
    let Ok(c_pass) = CString::new(password) else {
        return LDAP_OPERATIONS_ERROR;
    };

    let conv_data = Box::new(ConvData { password: c_pass });
    let conv = PamConv {
        conv: Some(converse),
        // SAFETY: `conv_data` lives for the duration of `pam_authenticate`.
        appdata_ptr: ptr::from_ref(conv_data.as_ref())
            .cast::<c_void>()
            .cast_mut(),
    };

    let mut pamh: *mut c_void = ptr::null_mut();
    let rc = unsafe {
        pam_start(
            DEFAULT_PAM_SERVICE.as_ptr(),
            c_user.as_ptr(),
            ptr::addr_of!(conv),
            ptr::addr_of_mut!(pamh),
        )
    };

    if rc != PAM_SUCCESS {
        let _ = log_error(
            ErrorLevel::Plugin,
            "schema-compat-pam".to_owned(),
            format!("pam_start failed for '{username}': rc={rc}"),
        );
        return map_pam_error(rc);
    }

    let rc = unsafe { pam_authenticate(pamh, PAM_SILENT) };
    let rc = if rc == PAM_SUCCESS {
        unsafe { pam_acct_mgmt(pamh, PAM_SILENT) }
    } else {
        rc
    };

    let result = map_pam_error(rc);

    if rc != PAM_SUCCESS {
        let errmsg = unsafe {
            let p = pam_strerror(pamh, rc);
            if p.is_null() {
                String::new()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        let _ = log_error(
            ErrorLevel::Plugin,
            "schema-compat-pam".to_owned(),
            format!("PAM auth failed for '{username}': {errmsg} ({rc})"),
        );
    }

    unsafe { pam_end(pamh, rc) };
    result
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_pam_error_success() {
        assert_eq!(map_pam_error(PAM_SUCCESS), LDAP_SUCCESS);
    }

    #[test]
    fn map_pam_error_unknown_user() {
        assert_eq!(map_pam_error(PAM_USER_UNKNOWN), LDAP_NO_SUCH_OBJECT);
    }

    #[test]
    fn map_pam_error_maxtries() {
        assert_eq!(map_pam_error(PAM_MAXTRIES), LDAP_CONSTRAINT_VIOLATION);
    }

    #[test]
    fn map_pam_error_auth_err() {
        assert_eq!(map_pam_error(PAM_AUTH_ERR), LDAP_INVALID_CREDENTIALS);
    }

    #[test]
    fn map_pam_error_perm_denied() {
        assert_eq!(map_pam_error(PAM_PERM_DENIED), LDAP_UNWILLING_TO_PERFORM);
    }

    #[test]
    fn map_pam_error_new_authtok() {
        assert_eq!(map_pam_error(PAM_NEW_AUTHTOK_REQD), LDAP_INVALID_CREDENTIALS);
    }

    #[test]
    fn map_pam_error_acct_expired() {
        assert_eq!(map_pam_error(PAM_ACCT_EXPIRED), LDAP_INVALID_CREDENTIALS);
    }

    #[test]
    fn map_pam_error_other() {
        assert_eq!(map_pam_error(99), LDAP_OPERATIONS_ERROR);
    }
}
