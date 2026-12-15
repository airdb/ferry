# Ferry (AGW) Changelog

> **Ferry / AGW（Agent Gateway · "Agent Going Well"）** 演进与变更记录索引。

| 日期 | 版本 / 里程碑 | 核心变更摘要 |
| :--- | :--- | :--- |
| [2026-12-15](2026-12-15.md) | `v0.2.0-alpha.2` | **双域私钥隔离、自定义 DNS 与多跳诊断紧凑化**：独立 `bin/ferry-fcgen`（MITM CA 隔离 + 异步 `CertAgent` / `Singleflight`）、独立 `bin/ferry-keyless`（Ingress 零私钥卸载 + 常驻连接池 + Anti-Oracle 护栏）、`ferry-ctl cert test-fcgen/test-keyless`、双域 `[egress.dns.resolver]` / `[ingress.dns.resolver]`、`[egress.escapers.interface]` 网卡绑定、紧凑 `EGR_DNS_FAILED`（附带 DNS Server）与 `Proxy-Status` 1024B 总长硬上限 |
| [2026-12-09 §15](2026-12-09.md#15-egress-按域名-selective-https-mitm-与-ai-prompt-dlpv020-alpha1--三道护栏保护-apple-服务) | `v0.2.0-alpha.1` | **终端与 AI 出站深度防护**：按域名 Selective HTTPS MITM + AI Prompt DLP 原位脱敏/阻断、Apple/证书固定服务三道硬豁免护栏（含裸 IP `ClientHello` SNI 二次豁免与非 `0x16` 无损回退）、双域共享 `LocalRootCa`、AI SSE 零缓冲流式透传与 Egress 策略 `listener = "*"` 通配 |
| [2026-12-09](2026-12-09.md) · [Release Notes](v0.1.0.md) | **`v0.1.0`** | **首个正式版发布**：P0 生产四项 + AI 网关（Prompt DLP、TPM/RPM 配额与多模型 Failover）+ `ferry-trace` Phase 2 & `X-Ferry-Trace` `0..3` 四级渐进诊断 + L4 TCP/UDP 与动态压缩 + `ferry-conn` 50K 长连接治理 + `ferry-fingerprint` (`JA3`/`JA4`/`JA4H` 与伪装/域前置检测) + `merge_slashes` 路径规范化 + 独立 `ferry-tls`（零配置 Local Root CA `:8443` HTTPS、证书到期盘点、双向 mTLS 与 `scheme = "https"` 加密回源）+ Apache-2.0 `LICENSE` 与多平台 Release 流水线 |
| [2026-12-08](2026-12-08.md) | `v0.1.0-alpha.2` | Ingress/Egress 双域对称架构、`ferry-router` 索引引擎、跨国/身份路由、`ferry-waf` + `ferry-fw`、`ferry-cache`、`ferry-audit`、红蓝对抗（四级态势 + 蜜罐 + `drill`）、IPv6 出网修复、`ferry-trace` 全链路黑匣子与多跳追踪 |
| [2026-12-07](2026-12-07.md) | `v0.1.0-alpha.1` | 单二进制核心骨架、预编译 Condition DSL、`ferry-ratelimit`、BFE 风格两级 GSLB/`BLACKHOLE`、插件管线、Rustls `ssl_reject_handshake`、`ArcSwap` 热重载与 `airdb/rustbox` 双架构 Docker 部署 |
