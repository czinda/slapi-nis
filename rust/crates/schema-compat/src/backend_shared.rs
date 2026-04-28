// SPDX-License-Identifier: GPL-2.0-or-later
//! Shared backend infrastructure for the schema-compat plugin.
//!
//! Ported from `back-shr.c` and the config-reading portions of `back-sch.c`.
//! With the NIS plugin dropped, this module contains only schema-compat–
//! relevant logic: config types, config-entry parsing, set-membership testing,
//! and the startup priming thread.

use slapi_r_plugin::prelude::*;
use slapi_r_plugin::search::SearchScope;

// ─── Config attribute name constants ─────────────────────────────────────────

pub const ATTR_GROUP: &str = "schema-compat-container-group";
pub const ATTR_CONTAINER: &str = "schema-compat-container-rdn";
pub const ATTR_BASE: &str = "schema-compat-search-base";
pub const ATTR_FILTER: &str = "schema-compat-search-filter";
pub const ATTR_RESTRICT_SUBTREE: &str = "schema-compat-restrict-subtree";
pub const ATTR_IGNORE_SUBTREE: &str = "schema-compat-ignore-subtree";
pub const ATTR_RDN: &str = "schema-compat-entry-rdn";
pub const ATTR_ATTRIBUTE: &str = "schema-compat-entry-attribute";
pub const ATTR_ACCESS: &str = "schema-compat-check-access";
pub const ATTR_NSSWITCH: &str = "schema-compat-lookup-nsswitch";
pub const ATTR_NSSWITCH_MIN_ID: &str = "schema-compat-nsswitch-min-id";

/// Default subtree excluded from update processing when no
/// `schema-compat-ignore-subtree` is configured.
pub const DEFAULT_IGNORE_SUBTREE: &str = "cn=tasks,cn=config";

/// LDAP filter that matches schema-compat container configuration entries.
///
/// An entry must have all four of: group, base, filter, and rdn attributes.
pub const CONFIG_FILTER: &str = concat!(
    "(&(",
    "schema-compat-container-group=*",
    ")(",
    "schema-compat-search-base=*",
    ")(",
    "schema-compat-search-filter=*",
    ")(",
    "schema-compat-entry-rdn=*",
    "))"
);

/// Seconds to pause inside the priming thread before starting the scan.
///
/// Mirrors `PLUGIN_SCAN_DELAY` from back-shr.c.  The delay lets the DS event
/// loop and SSSD settle before we issue internal LDAP searches.
const SCAN_DELAY_SECS: u64 = 5;

// ─── Config types ─────────────────────────────────────────────────────────────

/// `NSSwitch` lookup mode for a schema-compat container.
///
/// Controls whether synthesized entries are augmented with data from the
/// system NSS resolver, and if so, which database (users or groups).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsswitchMode {
    /// No `NSSwitch` lookup; entries are sourced from LDAP only.
    None,
    /// Augment entries from `getpwnam`/`getpwuid` (`passwd` database).
    User,
    /// Augment entries from `getgrnam`/`getgrgid` (`group` database).
    Group,
}

/// Configuration for one schema-compat container (one `(group, set)` pair).
///
/// Parsed from a directory server config entry by [`read_set_config`].
/// Stored as the `backend_data` of the corresponding map entry so that the
/// search hook can access it directly without a map-key lookup.
pub struct SetConfig {
    /// Normalized group DN (e.g. `cn=users,cn=compat,dc=example,dc=com`).
    pub group: String,
    /// Container RDN within the group (e.g. `cn=users`), or empty string.
    pub set: String,
    /// Full container DN (`set,group`, normalized), or just `group` if `set`
    /// is empty.  Synthesized entries live directly under this DN.
    pub container_dn: String,
    /// LDAP search bases for the real (source) entries.
    pub bases: Vec<Sdn>,
    /// LDAP filter selecting source entries (always wrapped in parentheses).
    pub entry_filter: String,
    /// Restrict update handling to entries under these subtrees (empty = all).
    pub restrict_subtrees: Vec<Sdn>,
    /// Subtrees whose entries are silently ignored.
    pub ignore_subtrees: Vec<Sdn>,
    /// Format template for the synthesized entry RDN attribute value.
    pub rdn_format: String,
    /// Per-attribute format templates for the synthesized entries.
    pub attribute_formats: Vec<String>,
    /// Apply ACL checks when matching source entries against the filter.
    pub check_access: bool,
    /// `NSSwitch` lookup mode for this container.
    pub nsswitch: NsswitchMode,
    /// Minimum UID/GID when pulling entries from the `NSSwitch` `passwd`/`group`
    /// databases.  Defaults to 1000 (Fedora convention).
    pub nsswitch_min_id: u32,
    /// `associatedDomain` found in the first restrict-subtree that carries a
    /// `domainRelatedObject`.  Used for `FreeIPA` trust scenarios.
    pub associated_domain: Option<String>,
    /// When `true`, skip map-entry recomputation for modifications that do not
    /// touch any attribute referenced by this container's format templates.
    pub skip_uninteresting_updates: bool,
}

// ─── Config-entry reading helpers ─────────────────────────────────────────────

/// Read a boolean attribute; returns `default` when absent or unrecognised.
fn read_boolean(entry: &EntryRef, attr: &str, default: bool) -> bool {
    match entry.get_attr_charptr(attr).as_deref() {
        Some(s) if s.eq_ignore_ascii_case("yes")
            || s.eq_ignore_ascii_case("true")
            || s.eq_ignore_ascii_case("on")
            || s == "1" =>
        {
            true
        }
        Some(s) if s.eq_ignore_ascii_case("no")
            || s.eq_ignore_ascii_case("false")
            || s.eq_ignore_ascii_case("off")
            || s == "0" =>
        {
            false
        }
        _ => default,
    }
}

/// Read a string attribute and ensure it is wrapped in parentheses.
///
/// Returns `None` when the attribute is absent or empty.
fn read_filter_attr(entry: &EntryRef, attr: &str) -> Option<String> {
    let s = entry.get_attr_charptr(attr)?;
    if s.is_empty() {
        return None;
    }
    if s.starts_with('(') && s.ends_with(')') {
        Some(s)
    } else {
        Some(format!("({s})"))
    }
}

/// Read a multi-value DN attribute into a `Vec<Sdn>`.
fn read_sdnlist(entry: &EntryRef, attr: &str) -> Vec<Sdn> {
    entry
        .get_attr_strings(attr)
        .into_iter()
        .filter_map(|s| Sdn::try_from(s.as_str()).ok())
        .collect()
}

/// Search each DN in `restrict_subtrees` for an entry with
/// `objectclass=domainRelatedObject` and return its first `associatedDomain`
/// value, or `None` if none is found.
fn find_associated_domain(restrict_subtrees: &[Sdn], plugin_id: PluginIdRef) -> Option<String> {
    for subtree in restrict_subtrees {
        if let Ok(Some(domain)) = Search::find_first(
            subtree,
            SearchScope::Base,
            "(&(objectclass=domainRelatedObject)(associatedDomain=*))",
            plugin_id,
            |e| e.get_attr_charptr("associatedDomain"),
        ) {
            return Some(domain);
        }
    }
    None
}

// ─── Public config API ────────────────────────────────────────────────────────

/// Parse a `SetConfig` from a schema-compat configuration entry.
///
/// `group` and `set` are the values of `schema-compat-container-group` and
/// `schema-compat-container-rdn` already extracted from `entry`.  `plugin_id`
/// is needed for the internal LDAP search that looks up `associatedDomain`
/// under the restrict subtrees.
///
/// Returns `None` when any mandatory field (`schema-compat-search-base`,
/// `schema-compat-search-filter`, or `schema-compat-entry-rdn`) is absent.
#[must_use]
pub fn read_set_config(
    entry: &EntryRef,
    group: &str,
    set: &str,
    plugin_id: PluginIdRef,
) -> Option<SetConfig> {
    let bases: Vec<Sdn> = entry
        .get_attr_strings(ATTR_BASE)
        .into_iter()
        .filter_map(|s| Sdn::try_from(s.as_str()).ok())
        .collect();
    if bases.is_empty() {
        return None;
    }

    let entry_filter = read_filter_attr(entry, ATTR_FILTER)?;
    let rdn_format = entry.get_attr_charptr(ATTR_RDN)?;

    let restrict_subtrees = read_sdnlist(entry, ATTR_RESTRICT_SUBTREE);
    let mut ignore_subtrees = read_sdnlist(entry, ATTR_IGNORE_SUBTREE);
    if ignore_subtrees.is_empty() {
        if let Ok(s) = Sdn::try_from(DEFAULT_IGNORE_SUBTREE) {
            ignore_subtrees.push(s);
        }
    }

    let attribute_formats = entry.get_attr_strings(ATTR_ATTRIBUTE);
    let check_access = read_boolean(entry, ATTR_ACCESS, true);

    // Normalize group DN.
    let parsed_group = Sdn::try_from(group).ok()?;
    let group_ndn = parsed_group.to_dn_string();

    // Container DN: "<set>,<group>" or just "<group>" when set is empty.
    let container_dn = if set.is_empty() {
        group_ndn.clone()
    } else {
        format!("{set},{group_ndn}")
    };

    let nsswitch = match entry.get_attr_charptr(ATTR_NSSWITCH).as_deref() {
        Some(s) if s.eq_ignore_ascii_case("group") => NsswitchMode::Group,
        Some(s)
            if s.eq_ignore_ascii_case("user") || s.eq_ignore_ascii_case("passwd") =>
        {
            NsswitchMode::User
        }
        _ => NsswitchMode::None,
    };

    let nsswitch_min_id = entry
        .get_attr_charptr(ATTR_NSSWITCH_MIN_ID)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1000);

    // Honour the override env-var that disables the skip-uninteresting-updates
    // optimisation (used in tests only).
    let skip_uninteresting_updates = std::env::var(
        "schema_compat_plugin_process_uninteresting_updates_for_testing_only_no_i_really_mean_that",
    )
    .map_or(true, |v| v.is_empty() || v == "0");

    let associated_domain = find_associated_domain(&restrict_subtrees, plugin_id);

    Some(SetConfig {
        group: group_ndn,
        set: set.to_owned(),
        container_dn,
        bases,
        entry_filter,
        restrict_subtrees,
        ignore_subtrees,
        rdn_format,
        attribute_formats,
        check_access,
        nsswitch,
        nsswitch_min_id,
        associated_domain,
        skip_uninteresting_updates,
    })
}

// ─── Entry matching ───────────────────────────────────────────────────────────

/// Return `true` if `entry_dn` is within `scope` of `base_dn`.
///
/// Uses `slapi_sdn_scope_test` to perform the containment check.
fn sdn_in_scope(entry_dn: &SdnRef, base_dn: &SdnRef, scope: i32) -> bool {
    // SAFETY: both pointers are valid Slapi_DN *.
    unsafe { slapi_r_plugin::ffi::slapi_sdn_scope_test(entry_dn.as_ptr(), base_dn.as_ptr(), scope) != 0 }
}

/// Return `true` when the entry DN falls within `scope` of `base_ndn` and
/// the entry matches `filter_str`.
///
/// `filter_str` must be a valid LDAP filter string.  The filter is compiled
/// and freed on every call; callers that check many entries should pre-compile
/// the filter using [`SlapiFilter`] directly.
fn entry_matches_base(
    pb: &mut PblockRef,
    entry: &EntryRef,
    base_ndn: &str,
    scope: i32,
    filter_str: &str,
) -> bool {
    let Ok(parsed_base) = Sdn::try_from(base_ndn) else {
        return false;
    };
    let entry_sdn = entry.get_sdnref();
    if !sdn_in_scope(&entry_sdn, &parsed_base, scope) {
        return false;
    }
    // Compile the filter and test the entry.
    let Some(filter) = SlapiFilter::compile(filter_str) else {
        return false;
    };
    filter.test(pb, entry)
}

/// Return `true` when `entry` falls within one of `config.bases` (subtree
/// scope) and matches `config.entry_filter`, and is not excluded by the
/// ignore or restrict subtree lists.
///
/// Mirrors `backend_shr_entry_matches_set` from `back-shr.c`.
pub fn entry_in_set(pb: &mut PblockRef, entry: &EntryRef, config: &SetConfig) -> bool {
    const LDAP_SCOPE_SUBTREE: i32 = 2;

    let entry_sdn = entry.get_sdnref();

    // Must match at least one configured base.
    let in_a_base = config.bases.iter().any(|base| {
        entry_matches_base(pb, entry, &base.to_dn_string(), LDAP_SCOPE_SUBTREE, &config.entry_filter)
    });
    if !in_a_base {
        return false;
    }

    // If restrict_subtrees is non-empty, the entry must be under at least one.
    if !config.restrict_subtrees.is_empty()
        && !config
            .restrict_subtrees
            .iter()
            .any(|s| sdn_in_scope(&entry_sdn, s, LDAP_SCOPE_SUBTREE))
    {
        return false;
    }

    // Must not be under any ignore subtree.
    if config
        .ignore_subtrees
        .iter()
        .any(|s| sdn_in_scope(&entry_sdn, s, LDAP_SCOPE_SUBTREE))
    {
        return false;
    }

    true
}

/// Return `true` when `entry_dn` is a direct child of `plugin_base` and
/// matches the [`CONFIG_FILTER`].
///
/// Mirrors `backend_shr_entry_is_a_set` from `back-shr.c`.
pub fn is_config_entry(pb: &mut PblockRef, entry: &EntryRef, plugin_base: &str) -> bool {
    const LDAP_SCOPE_ONELEVEL: i32 = 1;
    entry_matches_base(pb, entry, plugin_base, LDAP_SCOPE_ONELEVEL, CONFIG_FILTER)
}

// ─── Startup / priming ────────────────────────────────────────────────────────

/// Spawn the background priming thread that populates the map cache.
///
/// The thread sleeps [`SCAN_DELAY_SECS`] seconds, then searches `plugin_base`
/// at `onelevel` scope with [`CONFIG_FILTER`] and calls `on_config_entry` for
/// each matching entry.  The caller is responsible for reading the entry,
/// building a `SetConfig`, and populating the map inside the callback.
///
/// `raw_pid` is the raw plugin-identity pointer from `plugin_id().raw_pid`.
/// It is stored as a `usize` so it can cross thread boundaries without
/// requiring an `unsafe impl Send` on `PluginIdRef`.
///
/// The spawned thread holds a clone of `shutdown` and exits as soon as it is
/// set to `true`, either before or after the initial sleep.
pub fn startup<F>(plugin_base: String, raw_pid: usize, shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>, on_config_entry: F)
where
    F: Fn(&EntryRef) + Send + 'static,
{
    std::thread::spawn(move || {
        if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(SCAN_DELAY_SECS));
        if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }

        let Ok(base) = Sdn::try_from(plugin_base.as_str()) else {
            return;
        };

        // SAFETY: raw_pid is the plugin-identity pointer set once at plugin
        // init and never written to again; reading it from this thread is safe.
        let pid = PluginIdRef {
            raw_pid: raw_pid as *const libc::c_void,
        };

        let _ = Search::for_each(&base, SearchScope::Onelevel, CONFIG_FILTER, pid, |e| {
            on_config_entry(e);
        });
    });
}
