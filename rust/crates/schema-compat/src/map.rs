//! In-memory domain→map→entry cache (`map.c` equivalent).
//!
//! The cache is a process-global `RwLock<MapData>` singleton.  Callers
//! acquire the appropriate guard through the public API; no raw pointer
//! arithmetic or POSIX tsearch trees are involved.
//!
//! NIS-specific functionality (`map_first`, `map_next`, `map_master_name`)
//! is intentionally omitted — the NIS server plugin is not being ported.

use std::any::Any;
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

/// Raw key or value stored in the map (binary-safe).
pub type MapBytes = Vec<u8>;

/// Per-entry data stored in the map.
///
/// Each entry has zero or more *keys* (indexed `0..n_keys`) and zero or more
/// *values*.  The value for key `i` is `values[i % values.len()]`, matching
/// the C `key_index % n_values` pattern.
///
/// `backend_data` is arbitrary plugin-specific state (e.g. a cached
/// synthesized `OwnedEntry`) stored alongside the raw key/value bytes.
pub struct MapEntry {
    pub keys: Vec<MapBytes>,
    pub values: Vec<MapBytes>,
    pub backend_data: Option<Box<dyn Any + Send + Sync>>,
}

/// Per-map state.
struct MapState {
    secure: bool,
    /// Entry ID → entry data.
    entries: HashMap<String, MapEntry>,
    /// For each key-index slot, key bytes → entry ID.  Grows as wider entries
    /// are inserted, never shrinks — matching the C high-water-mark behaviour.
    key_trees: Vec<HashMap<MapBytes, String>>,
    /// Map-level opaque data (e.g. `Arc<SetConfig>`).
    backend_data: Option<Box<dyn Any + Send + Sync>>,
}

struct MapData {
    /// domain → (`map_name` → `MapState`)
    domains: HashMap<String, HashMap<String, MapState>>,
}

static MAP: OnceLock<RwLock<MapData>> = OnceLock::new();

/// Initialise the global map singleton.  Idempotent — safe to call multiple
/// times; subsequent calls are no-ops.
pub fn init() {
    MAP.get_or_init(|| {
        RwLock::new(MapData {
            domains: HashMap::new(),
        })
    });
}

fn with_map<F, R>(f: F) -> R
where
    F: FnOnce(&MapData) -> R,
{
    let guard = MAP
        .get()
        .expect("map::init() not called")
        .read()
        .expect("map RwLock poisoned");
    f(&guard)
}

fn with_map_mut<F, R>(f: F) -> R
where
    F: FnOnce(&mut MapData) -> R,
{
    let mut guard = MAP
        .get()
        .expect("map::init() not called")
        .write()
        .expect("map RwLock poisoned");
    f(&mut guard)
}

// ─── Read-only queries ────────────────────────────────────────────────────────

/// Return `true` if the named domain is known.
#[must_use]
pub fn supports_domain(domain: &str) -> bool {
    with_map(|m| m.domains.contains_key(domain))
}

/// Return `(supported, secure)` for the named map in the named domain.
/// `supported` is `false` when the domain or map does not exist.
#[must_use]
pub fn supports_map(domain: &str, map: &str) -> (bool, bool) {
    with_map(|m| {
        m.domains
            .get(domain)
            .and_then(|d| d.get(map))
            .map_or((false, false), |ms| (true, ms.secure))
    })
}

/// Return `true` if an entry with the given ID exists in `domain/map`.
#[must_use]
pub fn check_entry(domain: &str, map: &str, id: &str) -> bool {
    with_map(|m| {
        m.domains
            .get(domain)
            .and_then(|d| d.get(map))
            .is_some_and(|ms| ms.entries.contains_key(id))
    })
}

/// Look up an entry by its first key (key-index 0).
///
/// Returns `(secure, key_bytes, value_bytes, id)` on a hit, `None` on a miss.
#[must_use]
pub fn match_key(domain: &str, map: &str, key: &[u8]) -> Option<(bool, Vec<u8>, Vec<u8>, String)> {
    with_map(|m| {
        let ms = m.domains.get(domain)?.get(map)?;
        let id = ms.key_trees.first()?.get(key)?;
        let entry = ms.entries.get(id)?;
        let k = entry.keys.first()?.clone();
        let v = entry.values.first()?.clone();
        Some((ms.secure, k, v, id.clone()))
    })
}

/// Iterate over every (key, value) pair stored under `id` in `domain/map`,
/// calling `f` for each.  If `f` returns `false`, iteration stops early and
/// this function returns `false`; otherwise returns `true`.
pub fn foreach_entry_id<F>(domain: &str, map: &str, id: &str, mut f: F) -> bool
where
    F: FnMut(bool, &[u8], &[u8], &str, usize, Option<&(dyn Any + Send + Sync)>) -> bool,
{
    with_map(|m| {
        let Some(ms) = m.domains.get(domain).and_then(|d| d.get(map)) else {
            return true;
        };
        let Some(entry) = ms.entries.get(id) else {
            return true;
        };
        for (ki, key) in entry.keys.iter().enumerate() {
            let value = &entry.values[ki % entry.values.len().max(1)];
            let bd = entry.backend_data.as_deref();
            if !f(ms.secure, key, value, id, ki, bd) {
                return false;
            }
        }
        true
    })
}

/// Iterate over all known domain names, calling `f` with each.
/// If `f` returns `false`, iteration stops early.
pub fn foreach_domain<F>(mut f: F)
where
    F: FnMut(&str) -> bool,
{
    with_map(|m| {
        for domain in m.domains.keys() {
            if !f(domain) {
                return;
            }
        }
    });
}

/// Iterate over every map in `domain`, calling `f(domain, map_name, secure,
/// backend_data)`.  If `f` returns `false`, iteration stops early.
pub fn foreach_map<F>(domain: &str, mut f: F)
where
    F: FnMut(&str, &str, bool, Option<&(dyn Any + Send + Sync)>) -> bool,
{
    with_map(|m| {
        let Some(maps) = m.domains.get(domain) else {
            return;
        };
        for (map_name, ms) in maps {
            let bd = ms.backend_data.as_deref();
            if !f(domain, map_name, ms.secure, bd) {
                return;
            }
        }
    });
}

// ─── Write operations ─────────────────────────────────────────────────────────

/// Register or update a map record.
///
/// If the map already exists, its `secure` flag and `backend_data` are
/// updated in place; existing entries are preserved.
pub fn set_map(
    domain: &str,
    map: &str,
    secure: bool,
    backend_data: Option<Box<dyn Any + Send + Sync>>,
) {
    with_map_mut(|m| {
        let domain_maps = m.domains.entry(domain.to_owned()).or_default();
        let ms = domain_maps.entry(map.to_owned()).or_insert_with(|| MapState {
            secure,
            entries: HashMap::new(),
            key_trees: vec![HashMap::new()],
            backend_data: None,
        });
        ms.secure = secure;
        ms.backend_data = backend_data;
    });
}

/// Remove all entries from a map, leaving the map record itself intact.
pub fn clear_map(domain: &str, map: &str) {
    with_map_mut(|m| {
        let Some(ms) = m.domains.get_mut(domain).and_then(|d| d.get_mut(map)) else {
            return;
        };
        ms.entries.clear();
        for tree in &mut ms.key_trees {
            tree.clear();
        }
        ms.key_trees.clear();
    });
}

/// Remove a map record and all its entries.  If it was the last map in the
/// domain, the domain record is also removed.
pub fn unset_map(domain: &str, map: &str) {
    with_map_mut(|m| {
        let Some(domain_maps) = m.domains.get_mut(domain) else {
            return;
        };
        domain_maps.remove(map);
        if domain_maps.is_empty() {
            m.domains.remove(domain);
        }
    });
}

/// Insert or update an entry in `domain/map`.
///
/// `keys` and `values` are parallel slices; they must not be empty (if either
/// is empty the entry is instead removed, matching the C behaviour).
pub fn set_entry(
    domain: &str,
    map: &str,
    id: &str,
    keys: Vec<MapBytes>,
    values: Vec<MapBytes>,
    backend_data: Option<Box<dyn Any + Send + Sync>>,
) {
    if keys.is_empty() || values.is_empty() {
        unset_entry(domain, map, id);
        return;
    }
    with_map_mut(|m| {
        let Some(ms) = m.domains.get_mut(domain).and_then(|d| d.get_mut(map)) else {
            return;
        };
        // Grow key_trees to accommodate wider entries.
        while ms.key_trees.len() < keys.len() {
            ms.key_trees.push(HashMap::new());
        }
        // Remove the old entry's keys from the key trees.
        if let Some(old) = ms.entries.get(id) {
            for (ki, old_key) in old.keys.iter().enumerate() {
                if let Some(tree) = ms.key_trees.get_mut(ki) {
                    tree.remove(old_key);
                }
            }
        }
        // Insert new key→id mappings.
        for (ki, key) in keys.iter().enumerate() {
            ms.key_trees[ki].insert(key.clone(), id.to_owned());
        }
        ms.entries.insert(
            id.to_owned(),
            MapEntry {
                keys,
                values,
                backend_data,
            },
        );
    });
}

/// Remove the entry with the given ID from `domain/map`.
pub fn unset_entry(domain: &str, map: &str, id: &str) {
    with_map_mut(|m| {
        let Some(ms) = m.domains.get_mut(domain).and_then(|d| d.get_mut(map)) else {
            return;
        };
        if let Some(old) = ms.entries.remove(id) {
            for (ki, old_key) in old.keys.iter().enumerate() {
                if let Some(tree) = ms.key_trees.get_mut(ki) {
                    tree.remove(old_key);
                }
            }
        }
    });
}

/// Iterate over every entry stored in `domain/map`, calling `f(id, backend_data)`
/// for each unique entry ID.
///
/// Iteration stops early if `f` returns `false`.  If the domain or map is not
/// found, the closure is never called and the function returns `true`.
pub fn for_each_entry<F>(domain: &str, map: &str, mut f: F) -> bool
where
    F: FnMut(&str, Option<&(dyn Any + Send + Sync)>) -> bool,
{
    with_map(|m| {
        let Some(ms) = m.domains.get(domain).and_then(|d| d.get(map)) else {
            return true;
        };
        for (id, entry) in &ms.entries {
            let bd = entry.backend_data.as_deref();
            if !f(id.as_str(), bd) {
                return false;
            }
        }
        true
    })
}

/// Return the number of entries stored in `domain/map`, or 0 if not found.
#[must_use]
pub fn map_size(domain: &str, map: &str) -> usize {
    with_map(|m| {
        m.domains
            .get(domain)
            .and_then(|d| d.get(map))
            .map_or(0, |ms| ms.entries.len())
    })
}
