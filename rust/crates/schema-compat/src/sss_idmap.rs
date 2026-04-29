// SPDX-License-Identifier: GPL-2.0-or-later
//! SSSD idmap library (`libsss_nss_idmap`) integration.
//!
//! Ported from `back-sch-sss_idmap.c`.  Provides SID lookups for users and
//! groups via the SSSD idmap library when it is available at runtime.
//!
//! All functions fail gracefully when the library is not installed: they return
//! `None` rather than panicking.

use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::OnceLock;

use libc::{c_char, c_int, c_uint, c_void};

/// Layout of `struct sss_nss_kv` from `<sss_nss_idmap.h>`.
#[repr(C)]
struct SssNssKv {
    key: *mut c_char,
    value: *mut c_char,
}

// ── libsss_nss_idmap function types ───────────────────────────────────────────

type FnGetSidById = unsafe extern "C" fn(id: c_uint, sid: *mut *mut c_char) -> c_int;
type FnGetOrigByName =
    unsafe extern "C" fn(name: *const c_char, kv_list: *mut *mut c_void) -> c_int;
type FnFreeKv = unsafe extern "C" fn(kv_list: *mut c_void);

struct IdmapHandle {
    _lib: *mut c_void, // dlopen handle — kept alive for the lifetime of the process
    get_sid_by_id: FnGetSidById,
    get_orig_by_name: Option<FnGetOrigByName>,
    /// `sss_nss_free_kv` frees both the key/value strings and the array itself.
    /// Falls back to `libc::free` (array only) when the symbol is absent.
    free_kv: Option<FnFreeKv>,
}

// SAFETY: the dlopen handle and function pointers are read-only after init.
unsafe impl Send for IdmapHandle {}
unsafe impl Sync for IdmapHandle {}

static IDMAP: OnceLock<Option<IdmapHandle>> = OnceLock::new();

// NSS status codes (same as in nss.rs)
const NSS_STATUS_SUCCESS: c_int = 1;

fn init_idmap() -> Option<IdmapHandle> {
    let lib_name = b"libsss_nss_idmap.so.0\0";

    let handle = unsafe {
        libc::dlopen(
            lib_name.as_ptr().cast::<c_char>(),
            libc::RTLD_NOW | libc::RTLD_LOCAL,
        )
    };
    if handle.is_null() {
        return None;
    }

    // SAFETY: we just opened the library; the handle is valid.
    // Cast through `*const ()` before transmuting to a fn pointer — the POSIX-correct
    // two-step that avoids UB on architectures where data and fn pointers differ in size.
    let get_sid_by_id = unsafe {
        let sym = libc::dlsym(handle, c"sss_nss_getsidbyid".as_ptr());
        if sym.is_null() {
            libc::dlclose(handle);
            return None;
        }
        std::mem::transmute::<*const (), FnGetSidById>(sym.cast::<()>())
    };

    let get_orig_by_name = unsafe {
        let sym = libc::dlsym(handle, c"sss_nss_getorigbyname".as_ptr());
        if sym.is_null() {
            None
        } else {
            Some(std::mem::transmute::<*const (), FnGetOrigByName>(sym.cast::<()>()))
        }
    };

    let free_kv = unsafe {
        let sym = libc::dlsym(handle, c"sss_nss_free_kv".as_ptr());
        if sym.is_null() {
            None
        } else {
            Some(std::mem::transmute::<*const (), FnFreeKv>(sym.cast::<()>()))
        }
    };

    Some(IdmapHandle { _lib: handle, get_sid_by_id, get_orig_by_name, free_kv })
}

fn get_idmap() -> Option<&'static IdmapHandle> {
    IDMAP.get_or_init(init_idmap).as_ref()
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Return the SID string for a Unix `uid` or `gid`.
///
/// Returns `None` when the SSSD idmap library is not available or the lookup
/// fails.
pub fn get_sid_by_id(id: u32) -> Option<String> {
    let handle = get_idmap()?;

    let mut sid_ptr: *mut c_char = ptr::null_mut();
    let rc = unsafe { (handle.get_sid_by_id)(id as c_uint, ptr::addr_of_mut!(sid_ptr)) };

    if rc != NSS_STATUS_SUCCESS || sid_ptr.is_null() {
        return None;
    }

    // SAFETY: `sid_ptr` is a valid nul-terminated string allocated by the library.
    let sid = unsafe { CStr::from_ptr(sid_ptr) }
        .to_str()
        .ok()
        .map(str::to_owned);

    // The library allocates the SID string; free it via `libc::free`.
    unsafe { libc::free(sid_ptr.cast::<c_void>()) };

    sid
}

/// Return a subset of the original SSSD attribute/value pairs for `name`.
///
/// Returns `None` when the library is not available, the function is not
/// exported, or the lookup fails.  The returned `Vec` contains `(key, value)`
/// string pairs drawn from the `kv_list` returned by `sss_nss_getorigbyname`.
///
/// Only the first value of each key is returned; multi-value attributes are
/// truncated.
#[must_use]
pub fn get_orig_by_name(name: &str) -> Option<Vec<(String, String)>> {
    let handle = get_idmap()?;
    let get_orig = handle.get_orig_by_name?;

    let Ok(c_name) = CString::new(name) else {
        return None;
    };

    let mut kv_list: *mut c_void = ptr::null_mut();
    let rc = unsafe { get_orig(c_name.as_ptr(), ptr::addr_of_mut!(kv_list)) };

    if rc != NSS_STATUS_SUCCESS || kv_list.is_null() {
        return None;
    }

    // The kv_list is a NULL-terminated array of `sss_nss_kv` structs.
    let mut result = Vec::new();
    // SAFETY: `kv_list` points to a valid array terminated by a {NULL,NULL} entry.
    let kv = kv_list.cast::<SssNssKv>();
    let mut i = 0usize;
    loop {
        let entry = unsafe { &*kv.add(i) };
        if entry.key.is_null() {
            break;
        }
        let k = unsafe { CStr::from_ptr(entry.key) }
            .to_str()
            .unwrap_or("")
            .to_owned();
        let v = if entry.value.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(entry.value) }
                .to_str()
                .unwrap_or("")
                .to_owned()
        };
        result.push((k, v));
        i += 1;
    }

    // Free the kv_list.  `sss_nss_free_kv` frees both the key/value strings and
    // the array.  When that symbol is absent, free each string individually and
    // then free the array to avoid leaking the inner strings.
    if let Some(free_kv_fn) = handle.free_kv {
        unsafe { free_kv_fn(kv_list) };
    } else {
        let kv = kv_list.cast::<SssNssKv>();
        let mut j = 0usize;
        loop {
            let entry = unsafe { &*kv.add(j) };
            if entry.key.is_null() {
                break;
            }
            unsafe { libc::free(entry.key.cast::<c_void>()) };
            if !entry.value.is_null() {
                unsafe { libc::free(entry.value.cast::<c_void>()) };
            }
            j += 1;
        }
        unsafe { libc::free(kv_list) };
    }

    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_sid_no_lib_returns_none_or_result() {
        // Either the library is present (result may be None for unknown id) or
        // the library is absent (returns None).  We just confirm no panic.
        let _ = get_sid_by_id(0);
    }

    #[test]
    fn get_orig_no_lib_returns_none_or_result() {
        let _ = get_orig_by_name("root");
    }
}
