use dashmap::DashMap;
use std::sync::Arc;
use tokio::sync::Notify;

/// Request Coalescing (Singleflight) coordinator to prevent cache stampede / thundering herd.
///
/// Only the first caller for a given cache key becomes the `Leader` (fetches upstream and stores
/// result); concurrent waiters block on a `Notify` until the leader drops `CoalesceGuard`, then
/// immediately read from L1 cache.
#[derive(Default)]
pub struct Singleflight {
    in_flight: DashMap<String, Arc<Notify>>,
}

pub enum CoalesceRole {
    Leader(CoalesceGuard),
    Waiter(Arc<Notify>),
}

pub struct CoalesceGuard {
    key: String,
    notify: Arc<Notify>,
    map: Arc<Singleflight>,
}

impl Drop for CoalesceGuard {
    fn drop(&mut self) {
        self.map.in_flight.remove(&self.key);
        self.notify.notify_waiters();
    }
}

impl Singleflight {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            in_flight: DashMap::new(),
        })
    }

    pub fn acquire(self: &Arc<Self>, key: &str) -> CoalesceRole {
        use dashmap::mapref::entry::Entry;
        match self.in_flight.entry(key.to_string()) {
            Entry::Occupied(occ) => CoalesceRole::Waiter(Arc::clone(occ.get())),
            Entry::Vacant(vac) => {
                let notify = Arc::new(Notify::new());
                vac.insert(Arc::clone(&notify));
                CoalesceRole::Leader(CoalesceGuard {
                    key: key.to_string(),
                    notify,
                    map: Arc::clone(self),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_singleflight_leader_and_waiter() {
        let sf = Singleflight::new();
        let leader = match sf.acquire("key-1") {
            CoalesceRole::Leader(g) => g,
            CoalesceRole::Waiter(_) => panic!("first should be leader"),
        };
        let waiter = match sf.acquire("key-1") {
            CoalesceRole::Waiter(n) => n,
            CoalesceRole::Leader(_) => panic!("second should wait"),
        };

        let handle = tokio::spawn(async move {
            waiter.notified().await;
            true
        });
        tokio::task::yield_now().await;
        drop(leader);
        assert!(handle.await.unwrap());

        // Next caller becomes leader cleanly after completion
        assert!(matches!(sf.acquire("key-1"), CoalesceRole::Leader(_)));
    }
}
