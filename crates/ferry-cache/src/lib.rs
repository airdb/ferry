//! Ferry Multi-Tier CDN Cache Engine:
//! - L1 Bounded Memory Cache (tracks exact byte footprint & evicts oldest/expired entries)
//! - L2 Sharded Disk Persistence (content-addressed SHA-256 blobs under `disk_dir`)
//! - Singleflight Request Coalescing (anti-stampede: 1 upstream fetch per concurrent miss)
//! - Stale-While-Revalidate (`HIT` / `STALE` / `MISS`)
//! - Exact key, prefix, and full cache purge

pub mod singleflight;
pub mod store;

pub use singleflight::{CoalesceGuard, Singleflight};
pub use store::{CacheEntry, CacheLookup, CacheSpec, CacheStats, TieredCache};
