use bytes::Bytes;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct CacheSpec {
    pub memory_max_bytes: usize,
    pub max_object_bytes: usize,
    pub disk_dir: Option<PathBuf>,
    pub default_ttl_secs: u64,
    pub stale_while_revalidate_secs: u64,
}

impl Default for CacheSpec {
    fn default() -> Self {
        Self {
            memory_max_bytes: 64 * 1024 * 1024, // 64 MB L1 memory
            max_object_bytes: 4 * 1024 * 1024,  // 4 MB per cached object
            disk_dir: None,
            default_ttl_secs: 60,
            stale_while_revalidate_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub key: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    #[serde(with = "serde_bytes_vec")]
    pub body: Bytes,
    pub created_epoch_secs: u64,
    pub ttl_secs: u64,
    pub swr_secs: u64,
}

impl CacheEntry {
    pub fn byte_size(&self) -> usize {
        self.key.len() + self.body.len() + 256
    }

    pub fn freshness(&self, now_secs: u64) -> CacheFreshness {
        let age = now_secs.saturating_sub(self.created_epoch_secs);
        if age < self.ttl_secs {
            CacheFreshness::Fresh
        } else if age < self.ttl_secs.saturating_add(self.swr_secs) {
            CacheFreshness::Stale
        } else {
            CacheFreshness::Expired
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheFreshness {
    Fresh,
    Stale,
    Expired,
}

#[derive(Debug, Clone)]
pub enum CacheLookup {
    Hit(CacheEntry),
    Stale(CacheEntry),
    Miss,
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheStats {
    pub entries: usize,
    pub memory_bytes: u64,
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
    pub stores: u64,
    pub purges: u64,
}

pub struct TieredCache {
    spec: CacheSpec,
    l1: DashMap<String, CacheEntry>,
    mem_bytes: AtomicU64,
    hits: AtomicU64,
    stale_hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
    purges: AtomicU64,
}

impl TieredCache {
    pub fn new(spec: CacheSpec) -> Self {
        if let Some(dir) = &spec.disk_dir {
            let _ = std::fs::create_dir_all(dir);
        }
        Self {
            spec,
            l1: DashMap::new(),
            mem_bytes: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stores: AtomicU64::new(0),
            purges: AtomicU64::new(0),
        }
    }

    pub fn spec(&self) -> &CacheSpec {
        &self.spec
    }

    pub fn get(&self, key: &str) -> CacheLookup {
        let now = now_epoch_secs();

        // L1 memory lookup
        if let Some(entry_ref) = self.l1.get(key) {
            let entry = entry_ref.value().clone();
            drop(entry_ref);
            match entry.freshness(now) {
                CacheFreshness::Fresh => {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return CacheLookup::Hit(entry);
                }
                CacheFreshness::Stale => {
                    self.stale_hits.fetch_add(1, Ordering::Relaxed);
                    return CacheLookup::Stale(entry);
                }
                CacheFreshness::Expired => {
                    self.remove_l1(key);
                }
            }
        }

        // L2 disk fallback lookup (promotes fresh entry back to L1)
        if let Some(entry) = self.read_disk(key) {
            match entry.freshness(now) {
                CacheFreshness::Fresh => {
                    self.insert_l1(entry.clone());
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return CacheLookup::Hit(entry);
                }
                CacheFreshness::Stale => {
                    self.stale_hits.fetch_add(1, Ordering::Relaxed);
                    return CacheLookup::Stale(entry);
                }
                CacheFreshness::Expired => {
                    self.remove_disk(key);
                }
            }
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        CacheLookup::Miss
    }

    pub fn put(
        &self,
        key: String,
        status: u16,
        headers: BTreeMap<String, String>,
        body: Bytes,
        ttl_secs: Option<u64>,
        swr_secs: Option<u64>,
    ) -> bool {
        if body.len() > self.spec.max_object_bytes {
            return false;
        }
        let entry = CacheEntry {
            key,
            status,
            headers,
            body,
            created_epoch_secs: now_epoch_secs(),
            ttl_secs: ttl_secs.unwrap_or(self.spec.default_ttl_secs),
            swr_secs: swr_secs.unwrap_or(self.spec.stale_while_revalidate_secs),
        };
        self.write_disk(&entry);
        self.insert_l1(entry);
        self.stores.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn purge_exact(&self, key: &str) -> usize {
        let mut count = 0;
        if self.remove_l1(key) {
            count += 1;
        }
        if self.remove_disk(key) && count == 0 {
            count += 1;
        }
        if count > 0 {
            self.purges.fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    pub fn purge_prefix(&self, prefix: &str) -> usize {
        let keys: Vec<String> = self
            .l1
            .iter()
            .filter(|r| r.key().starts_with(prefix))
            .map(|r| r.key().clone())
            .collect();
        let mut removed = 0;
        for k in keys {
            if self.remove_l1(&k) {
                removed += 1;
            }
            self.remove_disk(&k);
        }
        self.purges.fetch_add(removed as u64, Ordering::Relaxed);
        removed
    }

    pub fn purge_all(&self) -> usize {
        let count = self.l1.len();
        self.l1.clear();
        self.mem_bytes.store(0, Ordering::Relaxed);
        if let Some(dir) = &self.spec.disk_dir {
            let _ = std::fs::remove_dir_all(dir);
            let _ = std::fs::create_dir_all(dir);
        }
        self.purges.fetch_add(count as u64, Ordering::Relaxed);
        count
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.l1.len(),
            memory_bytes: self.mem_bytes.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
            stale_hits: self.stale_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            stores: self.stores.load(Ordering::Relaxed),
            purges: self.purges.load(Ordering::Relaxed),
        }
    }

    fn insert_l1(&self, entry: CacheEntry) {
        let sz = entry.byte_size() as u64;
        if self.spec.memory_max_bytes > 0 {
            self.evict_if_needed(sz);
        }
        if let Some(old) = self.l1.insert(entry.key.clone(), entry) {
            let old_sz = old.byte_size() as u64;
            self.mem_bytes.fetch_sub(old_sz.min(self.mem_bytes.load(Ordering::Relaxed)), Ordering::Relaxed);
        }
        self.mem_bytes.fetch_add(sz, Ordering::Relaxed);
    }

    fn remove_l1(&self, key: &str) -> bool {
        if let Some((_, old)) = self.l1.remove(key) {
            let sz = old.byte_size() as u64;
            let cur = self.mem_bytes.load(Ordering::Relaxed);
            self.mem_bytes.store(cur.saturating_sub(sz), Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    fn evict_if_needed(&self, incoming: u64) {
        let cap = self.spec.memory_max_bytes as u64;
        let now = now_epoch_secs();
        if self.mem_bytes.load(Ordering::Relaxed) + incoming <= cap {
            return;
        }
        // First evict expired entries
        let expired: Vec<String> = self
            .l1
            .iter()
            .filter(|r| r.value().freshness(now) == CacheFreshness::Expired)
            .map(|r| r.key().clone())
            .collect();
        for k in expired {
            self.remove_l1(&k);
        }
        // If still over budget, evict oldest entries
        if self.mem_bytes.load(Ordering::Relaxed) + incoming > cap {
            let mut by_age: Vec<(String, u64)> = self
                .l1
                .iter()
                .map(|r| (r.key().clone(), r.value().created_epoch_secs))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            for (k, _) in by_age {
                self.remove_l1(&k);
                if self.mem_bytes.load(Ordering::Relaxed) + incoming <= cap {
                    break;
                }
            }
        }
    }

    fn disk_path(&self, key: &str) -> Option<PathBuf> {
        let dir = self.spec.disk_dir.as_ref()?;
        let hex = format!("{:x}", Sha256::digest(key.as_bytes()));
        Some(dir.join(&hex[0..2]).join(format!("{hex}.json")))
    }

    fn write_disk(&self, entry: &CacheEntry) {
        let Some(path) = self.disk_path(&entry.key) else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(raw) = serde_json::to_vec(entry) {
            let _ = std::fs::write(path, raw);
        }
    }

    fn read_disk(&self, key: &str) -> Option<CacheEntry> {
        let path = self.disk_path(key)?;
        let raw = std::fs::read(path).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    fn remove_disk(&self, key: &str) -> bool {
        if let Some(path) = self.disk_path(key) {
            std::fs::remove_file(path).is_ok()
        } else {
            false
        }
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

mod serde_bytes_vec {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b.as_ref())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        Ok(Bytes::from(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tiered_l1_and_l2_disk_cache_and_purge() {
        let dir = std::env::temp_dir().join(format!("ferry-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let cache = TieredCache::new(CacheSpec {
            memory_max_bytes: 1024 * 1024,
            max_object_bytes: 64 * 1024,
            disk_dir: Some(dir.clone()),
            default_ttl_secs: 60,
            stale_while_revalidate_secs: 30,
        });

        assert!(matches!(cache.get("GET:example.com:/a"), CacheLookup::Miss));
        assert!(cache.put(
            "GET:example.com:/a".into(),
            200,
            BTreeMap::new(),
            Bytes::from_static(b"cached-body"),
            Some(60),
            Some(30),
        ));

        match cache.get("GET:example.com:/a") {
            CacheLookup::Hit(e) => assert_eq!(e.body, Bytes::from_static(b"cached-body")),
            _ => panic!("expected L1 hit"),
        }

        // Simulate restart with fresh L1 pointing at same L2 disk_dir -> must hit from L2!
        let cold_cache = TieredCache::new(CacheSpec {
            memory_max_bytes: 1024 * 1024,
            max_object_bytes: 64 * 1024,
            disk_dir: Some(dir.clone()),
            default_ttl_secs: 60,
            stale_while_revalidate_secs: 30,
        });
        match cold_cache.get("GET:example.com:/a") {
            CacheLookup::Hit(e) => assert_eq!(e.body, Bytes::from_static(b"cached-body")),
            _ => panic!("expected L2 disk hit"),
        }

        assert_eq!(cold_cache.purge_prefix("GET:example.com:"), 1);
        assert!(matches!(cold_cache.get("GET:example.com:/a"), CacheLookup::Miss));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
