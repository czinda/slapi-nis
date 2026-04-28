// SPDX-License-Identifier: GPL-3.0-or-later
//
// Generalised-time helpers shared by SLAPI plugins.

/// Format a Unix timestamp as a generalised-time string (`YYYYMMDDHHmmssZ`).
///
/// Converts `t` to UTC and formats it as the LDAP generalised-time syntax
/// (RFC 4517).  Use this when you need to format a specific timestamp
/// (e.g. `krbPasswordExpiration`, `krbLastPwdChange`).
#[must_use]
pub fn generalised_from(t: libc::time_t) -> String {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: t is a valid time_t; &mut tm is a valid output buffer.
    unsafe { libc::gmtime_r(&t, &mut tm) };
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
    )
}

/// Format the current UTC time as a generalised-time string (`YYYYMMDDHHmmssZ`).
#[must_use]
pub fn utc_now_generalised() -> String {
    // SAFETY: null pointer is the correct sentinel for libc::time to get "now".
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    generalised_from(now)
}

/// Parse a generalised-time string (`YYYYMMDDHHmmssZ`) into a UTC Unix timestamp.
///
/// Returns `None` if the string is shorter than 14 characters or cannot be parsed.
#[must_use]
pub fn parse_generalised(s: &str) -> Option<libc::time_t> {
    if s.len() < 14 {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let mon: i32 = s[4..6].parse().ok()?;
    let mday: i32 = s[6..8].parse().ok()?;
    let hour: i32 = s[8..10].parse().ok()?;
    let min: i32 = s[10..12].parse().ok()?;
    let sec: i32 = s[12..14].parse().ok()?;

    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = year - 1900;
    tm.tm_mon = mon - 1;
    tm.tm_mday = mday;
    tm.tm_hour = hour;
    tm.tm_min = min;
    tm.tm_sec = sec;

    let t = unsafe { libc::timegm(&mut tm) };
    if t == -1 {
        None
    } else {
        Some(t)
    }
}
