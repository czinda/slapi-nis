// SPDX-License-Identifier: GPL-3.0-or-later
//
//! Convenience helpers for fetching individual attribute values from
//! known-DN configuration entries.
//!
//! These wrappers keep per-plugin boilerplate minimal: plugins construct
//! the entry DN themselves (using their own realm-tree or config-DN strings)
//! and call [`get_entry_attr`] to read a single value.
//!
//! # Example
//!
//! ```rust,ignore
//! // Plugin constructs the IPA-specific DN from its own state:
//! let config_dn = format!("cn=ipaconfig,cn=etc,{}", realm_tree);
//! let sdn = Sdn::try_from(config_dn.as_str())?;
//!
//! let migration_enabled = get_entry_attr(&sdn, "ipaMigrationEnabled", plugin_id())
//!     .map(|v| v.eq_ignore_ascii_case("TRUE"))
//!     .unwrap_or(false);
//! ```

use crate::dn::SdnRef;
use crate::plugin::PluginIdRef;
use crate::search::Search;

/// Fetch a single attribute value from the entry at `dn`.
///
/// Returns the first value of `attr` as a `String`, or `None` when:
/// - the entry does not exist,
/// - the attribute is absent from the entry,
/// - the internal search fails for any reason.
#[must_use]
pub fn get_entry_attr(dn: &SdnRef, attr: &str, plugin_id: PluginIdRef) -> Option<String> {
    Search::get_entry(dn, plugin_id)
        .ok()
        .and_then(|e| e.get_attr_charptr(attr))
}
