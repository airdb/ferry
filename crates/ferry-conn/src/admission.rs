use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnRejectLevel {
    Global,
    Listener,
    ClientIp,
    Tenant,
}

impl ConnRejectLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Listener => "listener",
            Self::ClientIp => "ip",
            Self::Tenant => "tenant",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnLimits {
    /// Node-wide maximum concurrent connections (default `50_000`; `0` = unlimited)
    pub max_global_conns: u64,
    /// Soft watermark ratio (default `0.85`): triggers halved idle timeout to evict cold connections early
    pub soft_watermark_ratio: f64,
    /// Per-client-IP concurrent connection cap (default `512`; `0` = unlimited)
    pub max_conns_per_ip: u64,
    /// Optional per-listener concurrent connection cap
    pub listener_limits: HashMap<String, u64>,
    /// Optional per-tenant concurrent connection cap (`tenants.<id>.max_conns`)
    pub tenant_limits: HashMap<String, u64>,
}

impl Default for ConnLimits {
    fn default() -> Self {
        Self {
            max_global_conns: 50_000,
            soft_watermark_ratio: 0.85,
            max_conns_per_ip: 512,
            listener_limits: HashMap::new(),
            tenant_limits: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AdmissionStats {
    pub global_active: u64,
    pub global_limit: u64,
    pub soft_watermark_active: bool,
    pub rejected_global: u64,
    pub rejected_listener: u64,
    pub rejected_ip: u64,
    pub rejected_tenant: u64,
}

/// Four-tier atomic connection admission gate (`Global -> Listener -> ClientIp -> Tenant`)
/// issuing RAII `ConnPermit` guards that return quota automatically on `Drop`.
pub struct ConnAdmission {
    limits: RwLock<ConnLimits>,
    global_active: AtomicU64,
    by_listener: DashMap<String, AtomicU64>,
    by_ip: DashMap<IpAddr, AtomicU64>,
    by_tenant: DashMap<String, AtomicU64>,
    rejected_global: AtomicU64,
    rejected_listener: AtomicU64,
    rejected_ip: AtomicU64,
    rejected_tenant: AtomicU64,
    ops: AtomicU64,
}

impl Default for ConnAdmission {
    fn default() -> Self {
        Self::new(ConnLimits::default())
    }
}

impl ConnAdmission {
    pub fn new(limits: ConnLimits) -> Self {
        Self {
            limits: RwLock::new(limits),
            global_active: AtomicU64::new(0),
            by_listener: DashMap::new(),
            by_ip: DashMap::new(),
            by_tenant: DashMap::new(),
            rejected_global: AtomicU64::new(0),
            rejected_listener: AtomicU64::new(0),
            rejected_ip: AtomicU64::new(0),
            rejected_tenant: AtomicU64::new(0),
            ops: AtomicU64::new(0),
        }
    }

    pub fn update_limits(&self, new_limits: ConnLimits) {
        *self.limits.write() = new_limits;
    }

    pub fn global_active(&self) -> u64 {
        self.global_active.load(Ordering::Relaxed)
    }

    pub fn is_above_soft_watermark(&self) -> bool {
        let lim = self.limits.read();
        if lim.max_global_conns == 0 {
            return false;
        }
        let threshold = (lim.max_global_conns as f64 * lim.soft_watermark_ratio.clamp(0.1, 1.0)) as u64;
        self.global_active.load(Ordering::Relaxed) >= threshold.max(1)
    }

    pub fn try_acquire(
        self: &Arc<Self>,
        listener: &str,
        client_ip: IpAddr,
    ) -> Result<ConnPermit, ConnRejectLevel> {
        let op = self.ops.fetch_add(1, Ordering::Relaxed);
        if op % 4096 == 0 && self.by_ip.len() > 65536 {
            self.by_ip.retain(|_, v| v.load(Ordering::Relaxed) > 0);
        }

        let (global_cap, listener_cap, ip_cap) = {
            let g = self.limits.read();
            (
                g.max_global_conns,
                g.listener_limits.get(listener).copied().unwrap_or(0),
                g.max_conns_per_ip,
            )
        };

        // 1. Global cap
        if !try_inc_capped(&self.global_active, global_cap) {
            self.rejected_global.fetch_add(1, Ordering::Relaxed);
            return Err(ConnRejectLevel::Global);
        }

        // 2. Listener cap
        if listener_cap > 0 {
            let entry = self
                .by_listener
                .entry(listener.to_string())
                .or_insert_with(|| AtomicU64::new(0));
            if !try_inc_capped(entry.value(), listener_cap) {
                self.global_active.fetch_sub(1, Ordering::Relaxed);
                self.rejected_listener.fetch_add(1, Ordering::Relaxed);
                return Err(ConnRejectLevel::Listener);
            }
        }

        // 3. Per-IP cap
        if ip_cap > 0 {
            let entry = self
                .by_ip
                .entry(client_ip)
                .or_insert_with(|| AtomicU64::new(0));
            if !try_inc_capped(entry.value(), ip_cap) {
                if listener_cap > 0 {
                    if let Some(le) = self.by_listener.get(listener) {
                        le.fetch_sub(1, Ordering::Relaxed);
                    }
                }
                self.global_active.fetch_sub(1, Ordering::Relaxed);
                self.rejected_ip.fetch_add(1, Ordering::Relaxed);
                return Err(ConnRejectLevel::ClientIp);
            }
        }

        Ok(ConnPermit {
            admission: Arc::clone(self),
            listener: if listener_cap > 0 {
                Some(listener.to_string())
            } else {
                None
            },
            client_ip: if ip_cap > 0 { Some(client_ip) } else { None },
            tenant: None,
        })
    }

    pub fn stats(&self) -> AdmissionStats {
        let lim = self.limits.read();
        let active = self.global_active.load(Ordering::Relaxed);
        let soft = lim.max_global_conns > 0
            && active
                >= ((lim.max_global_conns as f64 * lim.soft_watermark_ratio.clamp(0.1, 1.0)) as u64)
                    .max(1);
        AdmissionStats {
            global_active: active,
            global_limit: lim.max_global_conns,
            soft_watermark_active: soft,
            rejected_global: self.rejected_global.load(Ordering::Relaxed),
            rejected_listener: self.rejected_listener.load(Ordering::Relaxed),
            rejected_ip: self.rejected_ip.load(Ordering::Relaxed),
            rejected_tenant: self.rejected_tenant.load(Ordering::Relaxed),
        }
    }

    /// Acquire a standalone RAII `TenantPermit` for L7 requests, WebSocket tunnels, and SSE streams.
    pub fn try_acquire_tenant(
        self: &Arc<Self>,
        tenant: &str,
    ) -> Result<Option<TenantPermit>, ConnRejectLevel> {
        let tenant_cap = {
            let g = self.limits.read();
            g.tenant_limits.get(tenant).copied().unwrap_or(0)
        };
        if tenant_cap == 0 {
            return Ok(None);
        }
        let entry = self
            .by_tenant
            .entry(tenant.to_string())
            .or_insert_with(|| AtomicU64::new(0));
        if !try_inc_capped(entry.value(), tenant_cap) {
            self.rejected_tenant.fetch_add(1, Ordering::Relaxed);
            return Err(ConnRejectLevel::Tenant);
        }
        Ok(Some(TenantPermit {
            admission: Arc::clone(self),
            tenant: tenant.to_string(),
        }))
    }
}

pub struct TenantPermit {
    admission: Arc<ConnAdmission>,
    tenant: String,
}

impl Drop for TenantPermit {
    fn drop(&mut self) {
        if let Some(te) = self.admission.by_tenant.get(&self.tenant) {
            te.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub struct ConnPermit {
    admission: Arc<ConnAdmission>,
    listener: Option<String>,
    client_ip: Option<IpAddr>,
    tenant: Option<String>,
}

impl ConnPermit {
    /// Upgrade an accepted connection permit once L7 Tenant resolution completes.
    pub fn upgrade_tenant(&mut self, tenant: &str) -> Result<(), ConnRejectLevel> {
        if self.tenant.is_some() {
            return Ok(());
        }
        let tenant_cap = {
            let g = self.admission.limits.read();
            g.tenant_limits.get(tenant).copied().unwrap_or(0)
        };
        if tenant_cap == 0 {
            return Ok(());
        }
        let entry = self
            .admission
            .by_tenant
            .entry(tenant.to_string())
            .or_insert_with(|| AtomicU64::new(0));
        if !try_inc_capped(entry.value(), tenant_cap) {
            self.admission
                .rejected_tenant
                .fetch_add(1, Ordering::Relaxed);
            return Err(ConnRejectLevel::Tenant);
        }
        self.tenant = Some(tenant.to_string());
        Ok(())
    }

    /// Re-evaluate per-IP quota when Real IP is resolved via trusted `X-Forwarded-For` / `PROXY protocol`.
    pub fn rebind_real_ip(&mut self, real_ip: IpAddr) -> Result<(), ConnRejectLevel> {
        if self.client_ip == Some(real_ip) {
            return Ok(());
        }
        let ip_cap = self.admission.limits.read().max_conns_per_ip;
        if ip_cap == 0 {
            return Ok(());
        }
        let entry = self
            .admission
            .by_ip
            .entry(real_ip)
            .or_insert_with(|| AtomicU64::new(0));
        if !try_inc_capped(entry.value(), ip_cap) {
            self.admission.rejected_ip.fetch_add(1, Ordering::Relaxed);
            return Err(ConnRejectLevel::ClientIp);
        }
        if let Some(old_ip) = self.client_ip.replace(real_ip) {
            if let Some(prev) = self.admission.by_ip.get(&old_ip) {
                prev.fetch_sub(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        if let Some(t) = &self.tenant {
            if let Some(te) = self.admission.by_tenant.get(t) {
                te.fetch_sub(1, Ordering::Relaxed);
            }
        }
        if let Some(ip) = &self.client_ip {
            if let Some(ie) = self.admission.by_ip.get(ip) {
                ie.fetch_sub(1, Ordering::Relaxed);
            }
        }
        if let Some(l) = &self.listener {
            if let Some(le) = self.admission.by_listener.get(l) {
                le.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.admission.global_active.fetch_sub(1, Ordering::Relaxed);
    }
}

fn try_inc_capped(counter: &AtomicU64, cap: u64) -> bool {
    if cap == 0 {
        counter.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        if cur >= cap {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_four_tier_admission_soft_watermark_and_raii_drop() {
        let mut listener_limits = HashMap::new();
        listener_limits.insert("ws_8080".into(), 3);
        let mut tenant_limits = HashMap::new();
        tenant_limits.insert("acme".into(), 1);

        let adm = Arc::new(ConnAdmission::new(ConnLimits {
            max_global_conns: 4,
            soft_watermark_ratio: 0.75, // >= 3 triggers soft watermark
            max_conns_per_ip: 2,
            listener_limits,
            tenant_limits,
        }));

        let ip1: IpAddr = "203.0.113.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.2".parse().unwrap();

        let mut p1 = adm.try_acquire("ws_8080", ip1).unwrap();
        p1.upgrade_tenant("acme").unwrap();

        let mut p2 = adm.try_acquire("ws_8080", ip1).unwrap();
        // Tenant acme limit is 1 -> rejected at Tenant tier!
        assert_eq!(p2.upgrade_tenant("acme"), Err(ConnRejectLevel::Tenant));

        // 3rd connection from ip1 -> rejected at ClientIp tier (limit 2)!
        assert_eq!(
            adm.try_acquire("ws_8080", ip1).err(),
            Some(ConnRejectLevel::ClientIp)
        );
        assert!(!adm.is_above_soft_watermark());

        // 3rd connection on ws_8080 from ip2 -> succeeds & crosses 75% soft watermark (3/4)!
        let p3 = adm.try_acquire("ws_8080", ip2).unwrap();
        assert!(adm.is_above_soft_watermark());

        // 4th connection on ws_8080 -> hits Listener cap (3)!
        assert_eq!(
            adm.try_acquire("ws_8080", ip2).err(),
            Some(ConnRejectLevel::Listener)
        );

        // 4th connection on other listener -> hits Global cap on 5th!
        let p4 = adm.try_acquire("egress_3128", ip2).unwrap();
        assert_eq!(
            adm.try_acquire("egress_3128", "203.0.113.9".parse().unwrap()).err(),
            Some(ConnRejectLevel::Global)
        );

        drop(p1);
        drop(p2);
        drop(p3);
        drop(p4);
        assert_eq!(adm.global_active(), 0);
    }
}
