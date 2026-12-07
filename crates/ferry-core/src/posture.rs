use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU8, Ordering};

/// Runtime defense posture for Red/Blue team exercises and wartime incident response.
/// Stored in a lock-free `AtomicPosture` so switching via Admin API takes effect immediately (0ms)
/// across WAF, Honeypot/Tarpit, and Compliance Audit engines without reloading config.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityPosture {
    /// Routine production posture: obeys per-route WAF and audit policies.
    #[default]
    Normal = 0,
    /// Heightened alert: lowers WAF anomaly threshold and raises telemetry visibility.
    Alert = 1,
    /// Active attack / HVV wartime: forces WAF block + 1-strike auto-ban, doubles tarpit delay,
    /// and upgrades external ICAP audit errors to fail_closed.
    Wartime = 2,
    /// Emergency zero-day mitigation: strictest WAF threshold (2), immediate ban, fail_closed audit.
    Lockdown = 3,
}

impl SecurityPosture {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Alert,
            2 => Self::Wartime,
            3 => Self::Lockdown,
            _ => Self::Normal,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Alert => "alert",
            Self::Wartime => "wartime",
            Self::Lockdown => "lockdown",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "normal" | "0" => Some(Self::Normal),
            "alert" | "1" => Some(Self::Alert),
            "wartime" | "2" => Some(Self::Wartime),
            "lockdown" | "3" => Some(Self::Lockdown),
            _ => None,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Normal => "Routine production mode — follows configured WAF, honeypot, and audit policies.",
            Self::Alert => "Heightened alert — tightens WAF anomaly threshold to <=3 for early threat detection.",
            Self::Wartime => "Wartime defense — forces WAF block + 1-strike auto-ban, 2x tarpit delay, ICAP fail_closed.",
            Self::Lockdown => "Emergency lockdown — strictest WAF threshold (<=2), instant ban, 2x tarpit delay, ICAP fail_closed.",
        }
    }
}

/// Lock-free atomic handle shared across `FerryEngine`, `WafEngine`, `HoneypotPlugin`, and `AuditEngine`.
#[derive(Debug)]
pub struct AtomicPosture {
    state: AtomicU8,
}

impl Default for AtomicPosture {
    fn default() -> Self {
        Self::new(SecurityPosture::Normal)
    }
}

impl AtomicPosture {
    pub fn new(initial: SecurityPosture) -> Self {
        Self {
            state: AtomicU8::new(initial.as_u8()),
        }
    }

    pub fn get(&self) -> SecurityPosture {
        SecurityPosture::from_u8(self.state.load(Ordering::Relaxed))
    }

    /// Atomically updates posture and returns the previous posture.
    pub fn set(&self, next: SecurityPosture) -> SecurityPosture {
        let prev = self.state.swap(next.as_u8(), Ordering::AcqRel);
        SecurityPosture::from_u8(prev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_posture_parse_and_atomic_switch() {
        assert_eq!(SecurityPosture::parse_str("normal"), Some(SecurityPosture::Normal));
        assert_eq!(SecurityPosture::parse_str("ALERT"), Some(SecurityPosture::Alert));
        assert_eq!(SecurityPosture::parse_str("wartime"), Some(SecurityPosture::Wartime));
        assert_eq!(SecurityPosture::parse_str("lockdown"), Some(SecurityPosture::Lockdown));
        assert_eq!(SecurityPosture::parse_str("invalid"), None);

        let ap = AtomicPosture::default();
        assert_eq!(ap.get(), SecurityPosture::Normal);
        let prev = ap.set(SecurityPosture::Wartime);
        assert_eq!(prev, SecurityPosture::Normal);
        assert_eq!(ap.get(), SecurityPosture::Wartime);
        assert_eq!(ap.get().as_u8(), 2);
    }
}
