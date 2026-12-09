use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainState {
    Serving = 0,
    Draining = 1,
    Terminated = 2,
}

impl DrainState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::Draining => "draining",
            Self::Terminated => "terminated",
        }
    }
}

/// Coordinates zero-downtime rolling drain (`Serving -> Draining -> Terminated`):
/// - When `drain_healthcheck_503` is enabled, `/ping` returns `503` immediately in `Draining` state
///   so upstream load balancers / Kubernetes Services stop routing new connections to this node.
/// - Existing WebSocket / SSE / `CONNECT` / L4 streams continue running until natural close or `hard_stop`.
pub struct DrainCoordinator {
    state: AtomicU8,
    drain_healthcheck_503: AtomicBool,
    drain_tx: watch::Sender<bool>,
    hard_stop_tx: watch::Sender<bool>,
}

impl Default for DrainCoordinator {
    fn default() -> Self {
        Self::new(true)
    }
}

impl DrainCoordinator {
    pub fn new(drain_healthcheck_503: bool) -> Self {
        let (drain_tx, _) = watch::channel(false);
        let (hard_stop_tx, _) = watch::channel(false);
        Self {
            state: AtomicU8::new(DrainState::Serving as u8),
            drain_healthcheck_503: AtomicBool::new(drain_healthcheck_503),
            drain_tx,
            hard_stop_tx,
        }
    }

    pub fn set_drain_healthcheck_503(&self, enabled: bool) {
        self.drain_healthcheck_503.store(enabled, Ordering::Relaxed);
    }

    pub fn state(&self) -> DrainState {
        match self.state.load(Ordering::Acquire) {
            1 => DrainState::Draining,
            2 => DrainState::Terminated,
            _ => DrainState::Serving,
        }
    }

    pub fn is_draining(&self) -> bool {
        self.state() != DrainState::Serving
    }

    pub fn should_fail_healthcheck(&self) -> bool {
        self.is_draining() && self.drain_healthcheck_503.load(Ordering::Relaxed)
    }

    pub fn begin_drain(&self) -> bool {
        let prev = self.state.compare_exchange(
            DrainState::Serving as u8,
            DrainState::Draining as u8,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        if prev.is_ok() {
            let _ = self.drain_tx.send(true);
            true
        } else {
            false
        }
    }

    pub fn terminate(&self) {
        self.state
            .store(DrainState::Terminated as u8, Ordering::Release);
        let _ = self.drain_tx.send(true);
        let _ = self.hard_stop_tx.send(true);
    }

    pub fn subscribe_drain(&self) -> watch::Receiver<bool> {
        self.drain_tx.subscribe()
    }

    pub fn subscribe_hard_stop(&self) -> watch::Receiver<bool> {
        self.hard_stop_tx.subscribe()
    }
}
