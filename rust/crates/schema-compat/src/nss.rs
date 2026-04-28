// SPDX-License-Identifier: GPL-2.0-or-later
// Allow `&mut ptr` as FFI out-pointer argument; all usages are intentional
// and inside unsafe blocks.
#![allow(clippy::borrow_as_ptr)]
//! `NSSwitch` integration: user and group lookups via `libnss_sss.so.2`.
//!
//! Ported from `back-sch-nss.c` and `back-sch-nss_sss.c`.
//!
//! This module dynamically loads `libnss_sss.so.2` at first use and provides
//! Rust wrappers around the `_nss_sss_getpwnam_r`, `_nss_sss_getpwuid_r`,
//! `_nss_sss_getgrnam_r`, and `_nss_sss_getgrgid_r` entry points.  If the
//! library is not available, all lookup functions return `None`.
//!
//! The public API (`lookup_user`, `lookup_group`, `build_user_entry`,
//! `build_group_entry`) is used from the `handle_pre_search` hook to augment
//! LDAP search results with local `NSSwitch` data when a config entry has
//! `schema-compat-use-nsswitch` set.

use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::OnceLock;

use libc::{c_char, c_int, c_void, gid_t, uid_t};

use slapi_r_plugin::ffi as slapi_ffi;

use crate::format::build_dn;

// ── NSS status codes ──────────────────────────────────────────────────────────

const NSS_STATUS_SUCCESS: c_int = 1;
const NSS_STATUS_TRYAGAIN: c_int = -2;

// ── NSS function pointer types ────────────────────────────────────────────────

type FnGetpwnam = unsafe extern "C" fn(
    name: *const c_char,
    pwd: *mut libc::passwd,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::passwd,
    errnop: *mut c_int,
) -> c_int;

type FnGetpwuid = unsafe extern "C" fn(
    uid: uid_t,
    pwd: *mut libc::passwd,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::passwd,
    errnop: *mut c_int,
) -> c_int;

type FnGetgrnam = unsafe extern "C" fn(
    name: *const c_char,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
    errnop: *mut c_int,
) -> c_int;

type FnGetgrgid = unsafe extern "C" fn(
    gid: gid_t,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
    errnop: *mut c_int,
) -> c_int;

// ── NssContext ────────────────────────────────────────────────────────────────

/// Loaded `libnss_sss.so.2` handle and resolved function pointers.
struct NssContext {
    _lib: *mut c_void, // dlopen handle, kept alive for the process lifetime
    getpwnam: FnGetpwnam,
    getpwuid: FnGetpwuid,
    getgrnam: FnGetgrnam,
    getgrgid: FnGetgrgid,
}

// SAFETY: function pointers and the dlopen handle are read-only after init.
unsafe impl Send for NssContext {}
unsafe impl Sync for NssContext {}

static NSS_CTX: OnceLock<Option<NssContext>> = OnceLock::new();

fn load_nss_sss() -> Option<NssContext> {
    let handle = unsafe {
        libc::dlopen(
            c"libnss_sss.so.2".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_LOCAL,
        )
    };
    if handle.is_null() {
        return None;
    }

    macro_rules! sym {
        ($name:literal, $ty:ty) => {{
            let p = unsafe { libc::dlsym(handle, concat!($name, "\0").as_ptr().cast::<c_char>()) };
            if p.is_null() {
                unsafe { libc::dlclose(handle) };
                return None;
            }
            // SAFETY: we verified the symbol is present; the type is correct
            // per the libnss ABI for glibc NSS modules.
            unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
        }};
    }

    let getpwnam = sym!("_nss_sss_getpwnam_r", FnGetpwnam);
    let getpwuid = sym!("_nss_sss_getpwuid_r", FnGetpwuid);
    let getgrnam = sym!("_nss_sss_getgrnam_r", FnGetgrnam);
    let getgrgid = sym!("_nss_sss_getgrgid_r", FnGetgrgid);

    Some(NssContext { _lib: handle, getpwnam, getpwuid, getgrnam, getgrgid })
}

fn get_ctx() -> Option<&'static NssContext> {
    NSS_CTX.get_or_init(load_nss_sss).as_ref()
}

// ── Buffer management ─────────────────────────────────────────────────────────

const INITIAL_BUF_SIZE: usize = 1024;
const MAX_BUF_SIZE: usize = 65536;

/// Grow `buf` and retry an NSS call that returned `ERANGE`.
fn retry_buf<F>(mut f: F) -> Option<Vec<u8>>
where
    F: FnMut(&mut Vec<u8>) -> c_int,
{
    let mut buf = vec![0u8; INITIAL_BUF_SIZE];
    loop {
        let rc = f(&mut buf);
        if rc == NSS_STATUS_SUCCESS {
            return Some(buf);
        }
        if rc != NSS_STATUS_TRYAGAIN || buf.len() >= MAX_BUF_SIZE {
            return None;
        }
        buf.resize(buf.len() * 2, 0);
    }
}

// ── Low-level lookups ─────────────────────────────────────────────────────────

/// Look up a user by name using `_nss_sss_getpwnam_r`.
#[must_use]
pub fn getpwnam(name: &str) -> Option<libc::passwd> {
    let ctx = get_ctx()?;
    let Ok(c_name) = CString::new(name) else {
        return None;
    };

    let mut pwd = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result: *mut libc::passwd = ptr::null_mut();
    let mut lerrno: c_int = 0;

    retry_buf(|buf| {
        unsafe {
            (ctx.getpwnam)(
                c_name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len(),
                &mut result,
                &mut lerrno,
            )
        }
    })?;

    if result.is_null() {
        None
    } else {
        Some(pwd)
    }
}

/// Look up a user by UID using `_nss_sss_getpwuid_r`.
#[must_use]
pub fn getpwuid(uid: u32) -> Option<libc::passwd> {
    let ctx = get_ctx()?;

    let mut pwd = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result: *mut libc::passwd = ptr::null_mut();
    let mut lerrno: c_int = 0;

    retry_buf(|buf| {
        unsafe {
            (ctx.getpwuid)(
                uid as uid_t,
                &mut pwd,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len(),
                &mut result,
                &mut lerrno,
            )
        }
    })?;

    if result.is_null() {
        None
    } else {
        Some(pwd)
    }
}

/// Look up a group by name using `_nss_sss_getgrnam_r`.
#[must_use]
pub fn getgrnam(name: &str) -> Option<libc::group> {
    let ctx = get_ctx()?;
    let Ok(c_name) = CString::new(name) else {
        return None;
    };

    let mut grp = unsafe { std::mem::zeroed::<libc::group>() };
    let mut result: *mut libc::group = ptr::null_mut();
    let mut lerrno: c_int = 0;

    retry_buf(|buf| {
        unsafe {
            (ctx.getgrnam)(
                c_name.as_ptr(),
                &mut grp,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len(),
                &mut result,
                &mut lerrno,
            )
        }
    })?;

    if result.is_null() {
        None
    } else {
        Some(grp)
    }
}

/// Look up a group by GID using `_nss_sss_getgrgid_r`.
#[must_use]
pub fn getgrgid(gid: u32) -> Option<libc::group> {
    let ctx = get_ctx()?;

    let mut grp = unsafe { std::mem::zeroed::<libc::group>() };
    let mut result: *mut libc::group = ptr::null_mut();
    let mut lerrno: c_int = 0;

    retry_buf(|buf| {
        unsafe {
            (ctx.getgrgid)(
                gid as gid_t,
                &mut grp,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len(),
                &mut result,
                &mut lerrno,
            )
        }
    })?;

    if result.is_null() {
        None
    } else {
        Some(grp)
    }
}

// ── Helper: read a C string pointer (may be null) ─────────────────────────────

unsafe fn cstr_or_empty(ptr: *const c_char) -> &'static str {
    if ptr.is_null() {
        ""
    } else {
        CStr::from_ptr(ptr).to_str().unwrap_or("")
    }
}

// ── Entry construction ────────────────────────────────────────────────────────

/// Build a virtual POSIX user entry from a `passwd` struct.
///
/// The returned raw `Slapi_Entry *` is owned by the caller and must be freed
/// with `slapi_entry_free`.  Returns `None` if allocation or DN construction
/// fails.
///
/// Mirrors `backend_make_user_entry_from_nsswitch_passwd` from `back-sch-nss.c`.
#[must_use]
pub fn build_user_entry(
    pwd: &libc::passwd,
    container_sdn: &str,
    original_name: Option<&str>,
) -> Option<*mut c_void> {
    // SAFETY: pwd.pw_name is a valid C string from the NSS lookup buffer.
    let pw_name = unsafe { cstr_or_empty(pwd.pw_name) };
    let name_lower = pw_name.to_lowercase();

    // Build the DN: uid=<name>,<container>
    let dn = build_dn("uid", &name_lower, container_sdn)?;
    let Ok(c_dn) = CString::new(dn) else {
        return None;
    };

    let entry = unsafe { slapi_ffi::slapi_entry_alloc() };
    if entry.is_null() {
        return None;
    }

    macro_rules! add_str {
        ($attr:literal, $val:expr) => {
            if let Ok(c_val) = CString::new($val) {
                unsafe {
                    slapi_ffi::slapi_entry_add_string(
                        entry,
                        $attr.as_ptr().cast::<c_char>(),
                        c_val.as_ptr(),
                    );
                }
            }
        };
    }

    add_str!(b"objectClass\0", "top");
    add_str!(b"objectClass\0", "posixAccount");
    add_str!(b"uid\0", name_lower.as_str());

    // If the original name was an alias (different case or UPN), add it too.
    if let Some(orig) = original_name {
        if !orig.eq_ignore_ascii_case(&name_lower) {
            add_str!(b"uid\0", orig);
        }
    }

    // uidNumber and gidNumber as unsigned integers.
    let uid_str = pwd.pw_uid.to_string();
    let gid_str = pwd.pw_gid.to_string();
    add_str!(b"uidNumber\0", uid_str.as_str());
    add_str!(b"gidNumber\0", gid_str.as_str());

    let gecos = unsafe { cstr_or_empty(pwd.pw_gecos) };
    let cn = if gecos.is_empty() { pw_name } else { gecos };
    add_str!(b"cn\0", cn);
    add_str!(b"gecos\0", cn);

    let home = unsafe { cstr_or_empty(pwd.pw_dir) };
    add_str!(b"homeDirectory\0", home);

    let shell = unsafe { cstr_or_empty(pwd.pw_shell) };
    if !shell.is_empty() {
        add_str!(b"loginShell\0", shell);
    }

    // Optionally add ipaNT SID from libsss_nss_idmap.
    if let Some(sid) = crate::sss_idmap::get_sid_by_id(pwd.pw_uid) {
        add_str!(b"objectClass\0", "extensibleObject");
        add_str!(b"ipaNTSecurityIdentifier\0", sid.as_str());
    }

    // Set the DN last (mirrors the C code order).
    unsafe {
        let sdn = slapi_ffi::slapi_sdn_new_dn_byval(c_dn.as_ptr());
        if sdn.is_null() {
            slapi_ffi::slapi_entry_free(entry);
            return None;
        }
        slapi_ffi::slapi_entry_set_sdn(entry, sdn);
        let mut s = sdn;
        slapi_ffi::slapi_sdn_free(ptr::addr_of_mut!(s));
    }

    Some(entry)
}

/// Build a virtual POSIX group entry from a `group` struct.
///
/// The returned raw `Slapi_Entry *` is owned by the caller and must be freed
/// with `slapi_entry_free`.  Returns `None` if allocation or DN construction
/// fails.
///
/// Mirrors `backend_make_group_entry_from_nsswitch_group` from `back-sch-nss.c`.
#[must_use]
pub fn build_group_entry(
    grp: &libc::group,
    container_sdn: &str,
) -> Option<*mut c_void> {
    let gr_name = unsafe { cstr_or_empty(grp.gr_name) };
    let name_lower = gr_name.to_lowercase();

    let dn = build_dn("cn", &name_lower, container_sdn)?;
    let Ok(c_dn) = CString::new(dn) else {
        return None;
    };

    let entry = unsafe { slapi_ffi::slapi_entry_alloc() };
    if entry.is_null() {
        return None;
    }

    macro_rules! add_str {
        ($attr:literal, $val:expr) => {
            if let Ok(c_val) = CString::new($val) {
                unsafe {
                    slapi_ffi::slapi_entry_add_string(
                        entry,
                        $attr.as_ptr().cast::<c_char>(),
                        c_val.as_ptr(),
                    );
                }
            }
        };
    }

    add_str!(b"objectClass\0", "top");
    add_str!(b"objectClass\0", "posixGroup");
    add_str!(b"cn\0", name_lower.as_str());

    let gid_str = grp.gr_gid.to_string();
    add_str!(b"gidNumber\0", gid_str.as_str());

    // Walk the member list.
    if !grp.gr_mem.is_null() {
        let mut i = 0usize;
        loop {
            let mem_ptr = unsafe { *grp.gr_mem.add(i) };
            if mem_ptr.is_null() {
                break;
            }
            let mem = unsafe { cstr_or_empty(mem_ptr) };
            if !mem.is_empty() {
                add_str!(b"memberUid\0", mem);
            }
            i += 1;
        }
    }

    // Optionally add ipaNT SID from libsss_nss_idmap.
    if let Some(sid) = crate::sss_idmap::get_sid_by_id(grp.gr_gid) {
        add_str!(b"objectClass\0", "extensibleObject");
        add_str!(b"ipaNTSecurityIdentifier\0", sid.as_str());
    }

    unsafe {
        let sdn = slapi_ffi::slapi_sdn_new_dn_byval(c_dn.as_ptr());
        if sdn.is_null() {
            slapi_ffi::slapi_entry_free(entry);
            return None;
        }
        slapi_ffi::slapi_entry_set_sdn(entry, sdn);
        let mut s = sdn;
        slapi_ffi::slapi_sdn_free(ptr::addr_of_mut!(s));
    }

    Some(entry)
}

// ── High-level lookup + entry build ──────────────────────────────────────────

/// Look up a user by name (or by numeric UID string if `by_uid` is `true`) and
/// return a raw `Slapi_Entry *` suitable for sending to the LDAP client.
///
/// Returns `None` if the lookup fails, the UID is below `min_id`, or entry
/// construction fails.  The returned entry must be freed with `slapi_entry_free`.
#[must_use]
pub fn lookup_user(
    name: &str,
    by_uid: bool,
    container_sdn: &str,
    min_id: u32,
) -> Option<*mut c_void> {
    let pwd = if by_uid {
        let uid: u32 = name.parse().ok()?;
        getpwuid(uid)?
    } else {
        getpwnam(name)?
    };

    if pwd.pw_uid < min_id {
        return None;
    }

    let original_name = if by_uid { None } else { Some(name) };
    build_user_entry(&pwd, container_sdn, original_name)
}

/// Look up a group by name (or by numeric GID string if `by_gid` is `true`)
/// and return a raw `Slapi_Entry *` suitable for sending to the LDAP client.
///
/// Returns `None` if the lookup fails, the GID is below `min_id`, or entry
/// construction fails.  The returned entry must be freed with `slapi_entry_free`.
#[must_use]
pub fn lookup_group(
    name: &str,
    by_gid: bool,
    container_sdn: &str,
    min_id: u32,
) -> Option<*mut c_void> {
    let grp = if by_gid {
        let gid: u32 = name.parse().ok()?;
        getgrgid(gid)?
    } else {
        getgrnam(name)?
    };

    if grp.gr_gid < min_id {
        return None;
    }

    build_group_entry(&grp, container_sdn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nss_ctx_init_does_not_panic() {
        // Just confirm the OnceLock initialization completes without panicking.
        // The library may or may not be present; we just confirm no panic.
        let _ = get_ctx();
    }

    #[test]
    fn getpwnam_unknown_returns_none() {
        // If libnss_sss.so.2 is not present, get_ctx() returns None and the
        // function returns None immediately without calling any SLAPI FFI.
        let result = getpwnam("xyzzy_no_such_user_schema_compat_test");
        assert!(result.is_none());
    }

    #[test]
    fn getgrnam_unknown_returns_none() {
        let result = getgrnam("xyzzy_no_such_group_schema_compat_test");
        assert!(result.is_none());
    }
}
