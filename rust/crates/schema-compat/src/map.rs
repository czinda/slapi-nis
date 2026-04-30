//! In-memory domain→map→entry cache (`map.c` equivalent).
//!
//! The cache is a process-global `RwLock<MapData>` singleton.  Callers
//! acquire the appropriate guard through the public API; no raw pointer
//! arithmetic or POSIX tsearch trees are involved.
//!
//! # Keys and nrdn
//!
//! Each map entry is stored under a *normalized source DN* (`id`), which is
//! the lowercase NDN of the real source entry (e.g.
//! `uid=benchuser0001,ou=people,dc=example,dc=com`).  In addition, every
//! entry may carry one or more *nrdn* keys — the normalized RDN string
//! (e.g. `uid=benchuser0001`) stored as raw bytes in `MapEntry::keys`.
//! `key_trees[0]` is a secondary `HashMap` that maps nrdn bytes back to
//! the entry `id` for O(1) direct-lookup searches (the fast path in
//! `handle_pre_search`).
//!
//! # Concurrency and write pressure
//!
//! The `RwLock` is write-preferring on Linux (pthreads default).  NSS
//! cache-miss handling in `handle_pre_search` acquires the write lock to
//! insert a newly fetched NSS entry; under sustained concurrent read load
//! this can momentarily starve other reader threads.  The warm-up path
//! (`populate_set`) also holds the write lock while inserting entries.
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

/// Invoke `f` with the `backend_data` of the entry whose first key (key-index 0)
/// matches `key` in `domain/map`.
///
/// Returns `None` when the key is absent from the map; otherwise returns
/// `Some(f(backend_data))`.  `f` is called while the map read-lock is held —
/// it may read map data freely but must not attempt to acquire the write lock.
pub fn with_entry_by_key0<F, R>(domain: &str, map: &str, key: &[u8], f: F) -> Option<R>
where
    F: FnOnce(Option<&(dyn Any + Send + Sync)>) -> R,
{
    with_map(|m| {
        let ms = m.domains.get(domain)?.get(map)?;
        let id = ms.key_trees.first()?.get(key)?;
        let entry = ms.entries.get(id)?;
        Some(f(entry.backend_data.as_deref()))
    })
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

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn b(s: &str) -> MapBytes {
        s.as_bytes().to_vec()
    }

    fn add_entry(domain: &str, map: &str, id: &str, key: &str, value: &str) {
        set_entry(domain, map, id, vec![b(key)], vec![b(value)], None);
    }

    // ── Section 13 key/value generators ──────────────────────────────────────

    const BULK_DOMAIN: &str = "bulk.example.com";
    const BULK_N_MAPS: usize = 12;
    const BULK_N_ENTRIES: usize = 200;

    fn bkey(m: usize, e: usize) -> String {
        format!("user-{m:02}-{e:03}")
    }
    fn bid(m: usize, e: usize) -> String {
        format!("uid=user-{m:02}-{e:03}")
    }
    fn bval(m: usize, e: usize) -> String {
        format!(
            "user-{m:02}-{e:03}:x:{}:{}:Bulk User:/home/user-{m:02}-{e:03}:/bin/sh",
            2000 + e,
            2000 + m
        )
    }
    fn bval_upd(m: usize, e: usize) -> String {
        format!(
            "UPDATED:user-{m:02}-{e:03}:x:{}:{}:/home/user-{m:02}-{e:03}:/bin/sh",
            2000 + e,
            2000 + m
        )
    }
    fn bmap(m: usize) -> String {
        format!("bulk.map.{m:02}")
    }

    // ── Section 14 key/value generators ──────────────────────────────────────

    const MT_N_DOMAINS: usize = 4;
    const MT_N_MAPS: usize = 6;
    const MT_N_ENTRIES: usize = 150;
    const MT_N_READERS: usize = 8;
    const MT_N_WRITERS: usize = 4;
    const MT_ITERS_R: usize = 400;
    const MT_ITERS_W: usize = 150;
    const MT_N_EXTRA: usize = 50;

    fn mt_domain(prefix: &str, d: usize) -> String {
        format!("{prefix}.domain.{d:02}")
    }
    fn mt_mapname(m: usize) -> String {
        format!("mt.map.{m:02}")
    }
    fn mt_key(d: usize, m: usize, e: usize) -> String {
        format!("mt-{d:02}-{m:02}-{e:03}")
    }
    fn mt_id(d: usize, m: usize, e: usize) -> String {
        format!("uid=mt-{d:02}-{m:02}-{e:03}")
    }
    fn mt_val(d: usize, m: usize, e: usize) -> String {
        format!(
            "mt-{d:02}-{m:02}-{e:03}:x:{}:{}:MT:/home/mt:/bin/sh",
            3000 + e,
            3000 + d
        )
    }
    fn mt_val_w(tid: usize, d: usize, m: usize, e: usize) -> String {
        format!(
            "WR{tid:02}:mt-{d:02}-{m:02}-{e:03}:x:{}:{}:/home/mt:/bin/sh",
            3000 + e,
            3000 + d
        )
    }
    fn mt_extra_key(d: usize, m: usize, xe: usize) -> String {
        format!("mt-xtra-{d:02}-{m:02}-{xe:02}")
    }
    fn mt_extra_id(d: usize, m: usize, xe: usize) -> String {
        format!("uid=mt-xtra-{d:02}-{m:02}-{xe:02}")
    }

    // ── MT dataset helpers ────────────────────────────────────────────────────

    fn mt_populate(prefix: &str) {
        for d in 0..MT_N_DOMAINS {
            for m in 0..MT_N_MAPS {
                let domain = mt_domain(prefix, d);
                let mapname = mt_mapname(m);
                set_map(&domain, &mapname, false, None);
                for e in 0..MT_N_ENTRIES {
                    set_entry(
                        &domain,
                        &mapname,
                        &mt_id(d, m, e),
                        vec![b(&mt_key(d, m, e))],
                        vec![b(&mt_val(d, m, e))],
                        None,
                    );
                }
            }
        }
    }

    fn mt_purge_extra(prefix: &str) {
        for d in 0..MT_N_DOMAINS {
            for m in 0..MT_N_MAPS {
                let domain = mt_domain(prefix, d);
                let mapname = mt_mapname(m);
                for xe in 0..MT_N_EXTRA {
                    unset_entry(&domain, &mapname, &mt_extra_id(d, m, xe));
                }
            }
        }
    }

    fn mt_restore_all(prefix: &str) {
        for d in 0..MT_N_DOMAINS {
            for m in 0..MT_N_MAPS {
                let domain = mt_domain(prefix, d);
                let mapname = mt_mapname(m);
                for e in 0..MT_N_ENTRIES {
                    set_entry(
                        &domain,
                        &mapname,
                        &mt_id(d, m, e),
                        vec![b(&mt_key(d, m, e))],
                        vec![b(&mt_val(d, m, e))],
                        None,
                    );
                }
            }
        }
    }

    fn mt_verify_sizes(prefix: &str, expected: usize) {
        for d in 0..MT_N_DOMAINS {
            for m in 0..MT_N_MAPS {
                let sz = map_size(&mt_domain(prefix, d), &mt_mapname(m));
                assert_eq!(sz, expected, "size {}/{}", mt_domain(prefix, d), mt_mapname(m));
            }
        }
    }

    // Simple LCG (matches the period of the C rand_r seed space).
    fn lcg(seed: &mut usize) -> usize {
        *seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *seed
    }

    // ── Section 13: Bulk (12 maps × 200 entries) ──────────────────────────────

    /// 13a–13i: sequential bulk lifecycle — populate, spot-lookup, exhaustive
    /// lookup, iteration count, cross-map isolation, in-place update, partial
    /// unset, clear, and total-size accounting.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn bulk_populate_lookup_update_unset_clear() {
        init();

        // 13a: register all 12 maps and populate each with 200 entries
        for m in 0..BULK_N_MAPS {
            let mapname = bmap(m);
            set_map(BULK_DOMAIN, &mapname, false, None);
            for e in 0..BULK_N_ENTRIES {
                add_entry(BULK_DOMAIN, &mapname, &bid(m, e), &bkey(m, e), &bval(m, e));
            }
            assert_eq!(
                map_size(BULK_DOMAIN, &mapname),
                BULK_N_ENTRIES,
                "13a: size after populate map {m}"
            );
        }

        // 13b: spot-check a handful of entries across all 12 maps
        for m in 0..BULK_N_MAPS {
            let mapname = bmap(m);
            for e in [0usize, 1, 50, 99, 100, 150, 198, 199] {
                let result = match_key(BULK_DOMAIN, &mapname, bkey(m, e).as_bytes());
                assert!(result.is_some(), "13b: miss m={m} e={e}");
                let (_, _, v, id) = result.unwrap();
                assert_eq!(String::from_utf8(v).unwrap(), bval(m, e), "13b: value m={m} e={e}");
                assert_eq!(id, bid(m, e), "13b: id m={m} e={e}");
            }
        }

        // 13c: exhaustive lookup of all 200 entries in map 0
        {
            let mapname = bmap(0);
            for e in 0..BULK_N_ENTRIES {
                let result = match_key(BULK_DOMAIN, &mapname, bkey(0, e).as_bytes());
                assert!(result.is_some(), "13c: miss e={e}");
                let (_, _, v, id) = result.unwrap();
                assert_eq!(String::from_utf8(v).unwrap(), bval(0, e), "13c: value e={e}");
                assert_eq!(id, bid(0, e), "13c: id e={e}");
            }
        }

        // 13d: iteration count via for_each_entry (replaces NIS map_first/map_next)
        {
            let mapname = bmap(1);
            let mut count = 0usize;
            for_each_entry(BULK_DOMAIN, &mapname, |_id, _bd| {
                count += 1;
                true
            });
            assert_eq!(count, BULK_N_ENTRIES, "13d: iteration count");
        }

        // 13e: cross-map isolation — entry key present in own map, absent in next
        for m in 0..BULK_N_MAPS {
            let other = (m + 1) % BULK_N_MAPS;
            let key = bkey(m, 0);
            assert!(
                match_key(BULK_DOMAIN, &bmap(m), key.as_bytes()).is_some(),
                "13e: missing in own map {m}"
            );
            assert!(
                match_key(BULK_DOMAIN, &bmap(other), key.as_bytes()).is_none(),
                "13e: found in adjacent map {other}"
            );
        }

        // 13f: update all 200 entries in map 2; size must stay at 200
        {
            let mapname = bmap(2);
            for e in 0..BULK_N_ENTRIES {
                add_entry(BULK_DOMAIN, &mapname, &bid(2, e), &bkey(2, e), &bval_upd(2, e));
            }
            assert_eq!(map_size(BULK_DOMAIN, &mapname), BULK_N_ENTRIES, "13f: size unchanged");
            for e in (0..BULK_N_ENTRIES).step_by(40) {
                let result = match_key(BULK_DOMAIN, &mapname, bkey(2, e).as_bytes());
                assert!(result.is_some(), "13f: miss e={e}");
                let (_, _, v, _) = result.unwrap();
                assert_eq!(
                    String::from_utf8(v).unwrap(),
                    bval_upd(2, e),
                    "13f: updated value e={e}"
                );
            }
        }

        // 13g: unset first half (100) of map 5; size halves, survivors remain
        {
            let mapname = bmap(5);
            for e in 0..BULK_N_ENTRIES / 2 {
                unset_entry(BULK_DOMAIN, &mapname, &bid(5, e));
            }
            assert_eq!(
                map_size(BULK_DOMAIN, &mapname),
                BULK_N_ENTRIES / 2,
                "13g: half removed"
            );
            for e in (0..BULK_N_ENTRIES / 2).step_by(25) {
                assert!(
                    match_key(BULK_DOMAIN, &mapname, bkey(5, e).as_bytes()).is_none(),
                    "13g: deleted e={e} still present"
                );
            }
            for e in (BULK_N_ENTRIES / 2..BULK_N_ENTRIES).step_by(25) {
                assert!(
                    match_key(BULK_DOMAIN, &mapname, bkey(5, e).as_bytes()).is_some(),
                    "13g: survivor e={e} absent"
                );
            }
        }

        // 13h: clear map 11; adjacent map 10 must remain intact
        {
            let cleared = bmap(11);
            let adjacent = bmap(10);
            clear_map(BULK_DOMAIN, &cleared);
            let (supported, _) = supports_map(BULK_DOMAIN, &cleared);
            assert!(supported, "13h: cleared map must still be registered");
            assert_eq!(map_size(BULK_DOMAIN, &cleared), 0, "13h: cleared map must be empty");
            assert!(
                match_key(BULK_DOMAIN, &cleared, bkey(11, 0).as_bytes()).is_none(),
                "13h: cleared entry must be absent"
            );
            assert_eq!(
                map_size(BULK_DOMAIN, &adjacent),
                BULK_N_ENTRIES,
                "13h: adjacent map must be untouched"
            );
            assert!(
                match_key(BULK_DOMAIN, &adjacent, bkey(10, 0).as_bytes()).is_some(),
                "13h: adjacent entry must be present"
            );
        }

        // 13i: total size = initial − map-5 half-unset − map-11 cleared
        {
            let total: usize = (0..BULK_N_MAPS).map(|m| map_size(BULK_DOMAIN, &bmap(m))).sum();
            let expected = BULK_N_MAPS * BULK_N_ENTRIES
                - BULK_N_ENTRIES / 2  // map 5: first half unset
                - BULK_N_ENTRIES;     // map 11: cleared
            assert_eq!(total, expected, "13i: total size after mutations");
        }
    }

    // ── Section 14: Concurrent access (4 domains × 6 maps × 150 entries) ──────

    /// 14a–14d + 14e: populate, concurrent readers, mixed read/write, writer
    /// storm, and grand-total verification.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn mt_concurrent_access() {
        init();

        // 14a: single-threaded populate; verify per-map sizes
        mt_populate("mt");
        for d in 0..MT_N_DOMAINS {
            for m in 0..MT_N_MAPS {
                assert_eq!(
                    map_size(&mt_domain("mt", d), &mt_mapname(m)),
                    MT_N_ENTRIES,
                    "14a: d={d} m={m}"
                );
            }
        }

        // 14b: 8 concurrent readers, zero writers — every lookup must hit
        {
            let handles: Vec<_> = (0..MT_N_READERS)
                .map(|tid| {
                    std::thread::spawn(move || {
                        let (mut hits, mut misses) = (0usize, 0usize);
                        for i in 0..MT_ITERS_R {
                            let d = (i + tid * 13) % MT_N_DOMAINS;
                            let m = (i + tid * 7) % MT_N_MAPS;
                            let e = (i * (tid + 1) * 3 + 37) % MT_N_ENTRIES;
                            if match_key(
                                &mt_domain("mt", d),
                                &mt_mapname(m),
                                mt_key(d, m, e).as_bytes(),
                            )
                            .is_some()
                            {
                                hits += 1;
                            } else {
                                misses += 1;
                            }
                        }
                        (hits, misses)
                    })
                })
                .collect();
            let (total_hits, total_misses) = handles
                .into_iter()
                .map(|h| h.join().expect("reader panicked"))
                .fold((0usize, 0usize), |(ah, am), (h, ms)| (ah + h, am + ms));
            assert_eq!(total_misses, 0, "14b: misses must be zero");
            assert_eq!(total_hits, MT_N_READERS * MT_ITERS_R, "14b: total hits");
        }

        // 14c: 8 readers + 4 update-writers (set_entry only, no unset)
        //      Writers never remove entries so readers must never miss.
        {
            let r_handles: Vec<_> = (0..MT_N_READERS)
                .map(|tid| {
                    std::thread::spawn(move || {
                        let mut misses = 0usize;
                        for i in 0..MT_ITERS_R {
                            let d = (i + tid * 13) % MT_N_DOMAINS;
                            let m = (i + tid * 7) % MT_N_MAPS;
                            let e = (i * (tid + 1) * 3 + 37) % MT_N_ENTRIES;
                            if match_key(
                                &mt_domain("mt", d),
                                &mt_mapname(m),
                                mt_key(d, m, e).as_bytes(),
                            )
                            .is_none()
                            {
                                misses += 1;
                            }
                        }
                        misses
                    })
                })
                .collect();
            let w_handles: Vec<_> = (0..MT_N_WRITERS)
                .map(|tid| {
                    std::thread::spawn(move || {
                        for i in 0..MT_ITERS_W {
                            let d = (i + tid * 11) % MT_N_DOMAINS;
                            let m = (i + tid * 5) % MT_N_MAPS;
                            let e = (i * (tid + 2) * 7 + 19) % MT_N_ENTRIES;
                            set_entry(
                                &mt_domain("mt", d),
                                &mt_mapname(m),
                                &mt_id(d, m, e),
                                vec![b(&mt_key(d, m, e))],
                                vec![b(&mt_val_w(tid, d, m, e))],
                                None,
                            );
                        }
                    })
                })
                .collect();
            let total_misses: usize =
                r_handles.into_iter().map(|h| h.join().expect("reader panicked")).sum();
            w_handles.into_iter().for_each(|h| h.join().expect("writer panicked"));
            assert_eq!(total_misses, 0, "14c: update-only writers must not cause misses");
            mt_verify_sizes("mt", MT_N_ENTRIES);
        }

        // 14d: 8 storm-writers mix set/unset on a narrow range, then restore
        {
            let narrow = MT_N_ENTRIES / 4;
            let handles: Vec<_> = (0..MT_N_WRITERS * 2)
                .map(|tid| {
                    std::thread::spawn(move || {
                        for i in 0..MT_ITERS_W {
                            let d = (tid + i) % MT_N_DOMAINS;
                            let m = (tid * 3 + i) % MT_N_MAPS;
                            let e = (i * (tid + 1)) % narrow;
                            if i % 3 == 0 {
                                unset_entry(
                                    &mt_domain("mt", d),
                                    &mt_mapname(m),
                                    &mt_id(d, m, e),
                                );
                            } else {
                                set_entry(
                                    &mt_domain("mt", d),
                                    &mt_mapname(m),
                                    &mt_id(d, m, e),
                                    vec![b(&mt_key(d, m, e))],
                                    vec![b(&mt_val_w(tid, d, m, e))],
                                    None,
                                );
                            }
                        }
                    })
                })
                .collect();
            handles.into_iter().for_each(|h| h.join().expect("storm writer panicked"));
            mt_restore_all("mt");
            // 14e: grand total after storm + restore
            mt_verify_sizes("mt", MT_N_ENTRIES);
        }
    }

    // ── Section 14f: Stress ───────────────────────────────────────────────────

    /// Mixed stress (3 s): 8 stress workers + 2 rebuild workers.
    ///
    /// Operation mix per stress worker per iteration:
    ///   50 % read, 15 % update, 10 % insert-new, 10 % pure-unset, 15 % destructive.
    /// Rebuild workers clear and repopulate a random map each iteration.
    #[test]
    fn mt_stress_3s() {
        mt_stress_inner("mts3", 3);
    }

    /// Same as `mt_stress_3s` but runs for 60 seconds (mirrors C `MT_STRESS_SECS`).
    #[test]
    #[ignore]
    fn mt_stress_60s() {
        mt_stress_inner("mts60", 60);
    }

    #[allow(clippy::too_many_lines)]
    fn mt_stress_inner(prefix: &'static str, secs: u64) {
        const N_STRESS: usize = 12; // 8 readers + 4 writers
        const N_REBUILDERS: usize = 2;

        init();
        mt_populate(prefix);

        let deadline = Arc::new(Instant::now() + Duration::from_secs(secs));

        let stress_handles: Vec<_> = (0..N_STRESS)
            .map(|tid| {
                let dl = Arc::clone(&deadline);
                std::thread::spawn(move || {
                    let mut seed: usize =
                        (tid + 1).wrapping_mul(1_284_865_837).wrapping_add(1);
                    let mut total = 0u64;
                    while Instant::now() < *dl {
                        let d = lcg(&mut seed) % MT_N_DOMAINS;
                        let m = lcg(&mut seed) % MT_N_MAPS;
                        let e = lcg(&mut seed) % MT_N_ENTRIES;
                        let op = lcg(&mut seed) % 100;
                        let domain = mt_domain(prefix, d);
                        let mapname = mt_mapname(m);
                        if op < 50 {
                            // 50 % read — miss is valid under concurrent unset
                            let _ = match_key(&domain, &mapname, mt_key(d, m, e).as_bytes());
                        } else if op < 65 {
                            // 15 % update in-place (entry count stable)
                            set_entry(
                                &domain,
                                &mapname,
                                &mt_id(d, m, e),
                                vec![b(&mt_key(d, m, e))],
                                vec![b(&mt_val_w(tid, d, m, e))],
                                None,
                            );
                        } else if op < 75 {
                            // 10 % insert into extra key-space
                            let xe = lcg(&mut seed) % MT_N_EXTRA;
                            set_entry(
                                &domain,
                                &mapname,
                                &mt_extra_id(d, m, xe),
                                vec![b(&mt_extra_key(d, m, xe))],
                                vec![b(&mt_val_w(tid, d, m, xe))],
                                None,
                            );
                        } else if op < 85 {
                            // 10 % pure unset (no re-add)
                            unset_entry(&domain, &mapname, &mt_id(d, m, e));
                        } else {
                            // 15 % destructive unset + re-set
                            unset_entry(&domain, &mapname, &mt_id(d, m, e));
                            set_entry(
                                &domain,
                                &mapname,
                                &mt_id(d, m, e),
                                vec![b(&mt_key(d, m, e))],
                                vec![b(&mt_val_w(tid, d, m, e))],
                                None,
                            );
                        }
                        total += 1;
                    }
                    total
                })
            })
            .collect();

        let rebuild_handles: Vec<_> = (0..N_REBUILDERS)
            .map(|i| {
                let tid = N_STRESS + i;
                let dl = Arc::clone(&deadline);
                std::thread::spawn(move || {
                    let mut seed: usize =
                        (tid + 1).wrapping_mul(2_276_987_709).wrapping_add(1);
                    let mut total = 0u64;
                    while Instant::now() < *dl {
                        let d = lcg(&mut seed) % MT_N_DOMAINS;
                        let m = lcg(&mut seed) % MT_N_MAPS;
                        let domain = mt_domain(prefix, d);
                        let mapname = mt_mapname(m);
                        clear_map(&domain, &mapname);
                        for e in 0..MT_N_ENTRIES {
                            set_entry(
                                &domain,
                                &mapname,
                                &mt_id(d, m, e),
                                vec![b(&mt_key(d, m, e))],
                                vec![b(&mt_val(d, m, e))],
                                None,
                            );
                        }
                        total += 1;
                    }
                    total
                })
            })
            .collect();

        let total_ops: u64 = stress_handles
            .into_iter()
            .map(|h| h.join().expect("stress worker panicked"))
            .sum::<u64>()
            + rebuild_handles
                .into_iter()
                .map(|h| h.join().expect("rebuild worker panicked"))
                .sum::<u64>();

        // Purge extra entries, restore canonical dataset, verify sizes.
        mt_purge_extra(prefix);
        mt_restore_all(prefix);
        mt_verify_sizes(prefix, MT_N_ENTRIES);
        assert!(total_ops > 0, "at least one operation must have completed");
    }
}
