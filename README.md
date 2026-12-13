<p align="center">
  <img src="assets/favicon.svg" width="92" alt="AGW — Agent Gateway (Ferry)" />
</p>

<h1 align="center">Ferry (AGW · Agent Gateway)</h1>

<p align="center">
  <strong>"Agent Going Well" — 双域对称（Ingress 入站 + Egress 出站）、单二进制与分布式双模的 Rust 高性能边缘网关、安全代理与全链路可观测平台</strong>
</p>

---

## 1. 核心定位与设计哲学

**Ferry (`AGW`)** 融合了现代工业级反向代理、出站代理与 CDN 网关的核心架构精髓，用纯异步 Rust（`Tokio` + `Hyper 1.x` + `Rustls`）构建统一的数据面与控制面：

- **Ingress / Egress 双域严格对称**：
  - **入站域 (`ferry-ingress` -> `ferry-upstream`)**：专注公网/内网流量接入、多租户隔离、Rustls SNI 与 `ssl_reject_handshake` 防探测、WebSocket (`101 Switching Protocols`) 双向升级、BFE 风格两级 GSLB / `BLACKHOLE` 过载抛流、L1/L2 多级缓存与 Singleflight 回源合并、零延迟流量镜像与 Shadow Diff (`ferry-mirror`)。
  - **出站域 (`ferry-egress` -> `ferry-escaper`)**：专注工作站与 AI Agent / 微服务安全出网治理、`HTTP CONNECT` 隧道与明文 HTTP 转发、**按域名可选的 Selective HTTPS MITM 解密与 AI Prompt DLP 原位脱敏**（内置 Apple `*.icloud.com`/`*.apple.com` 等证书固定服务三道硬豁免护栏与 AI SSE 零缓冲流式透传）、域名/IPv4/IPv6 白名单、Anti-SSRF 私网与云元数据（`169.254.169.254` / `fd00:ec2::254`）阻断、以及多级 `ProxyChain` 级联代理。
- **AI Agent Gateway (`AGW`) 原生数据安全与模型治理**：
  - **Prompt / 敏感数据出境 DLP 防泄漏（联动 `ferry-audit`）**：支持 `block`、`mask`（原位替换为 `[REDACTED:OPENAI_KEY]` / `[REDACTED:CREDIT_CARD]` 等后安全放行）与 `audit_only`（战时自动提级为 `block`），内置 OpenAI/Anthropic/GitHub/AWS/PEM 私钥、Luhn 校验银行卡、ISO 7064 Mod 11-2 校验二代身份证及 Prompt 注入检测，所有命中实时记入 `ferry-audit` SHA-256 防篡改哈希链。
  - **Token 级配额限流（TPM / RPM）与多模型自动 Failover**：内置零依赖 BPE Token 估算 + 响应 `usage.total_tokens` 真实消耗差额回冲对账（`llm_quota`），搭配 `lb = "priority_failover"` 按优先级自动在 `429` / `503` / 超时时切换至备用模型集群并原位重写 JSON `"model"`、`Host` 与 `Authorization` 头。
- **L4 TCP/UDP 透明四层转发与全算法响应压缩**：支持 `[streams.*]` 四层 TCP（含出向 `PROXY protocol v1` 真实 IP 注入）与 UDP 会话级透明代理；内置 `zstd` / `br` (`Brotli`) / `gzip` (`Accept-Encoding` Q 值协商) 动态响应压缩（`compress`）。
- **多维流量与设备指纹治理 (`ferry-fingerprint`)**：零 C 库依赖、零解密损耗的跨层被动指纹引擎：入站 TLS 通过 `PrefixedStream` 首包零拷贝嗅探提取完整 `JA3` + 抗 Chrome 扩展随机化的 **`JA4`**，出站 `HTTPS CONNECT` 与 L4 TCP **无需 MITM 解密**即可旁路识别隧道首包明文 `ClientHello` `JA4`，HTTP 层按原始 Header 顺序计算 **`JA4H`**；内置跨层伪装检测（识别顶着浏览器 UA 的 Python/curl/Go 脚本 `ua_tls_mismatch`、`sec_ch_mismatch` 及 `TLS SNI != HTTP Host` 域前置攻击 `421`），原生接入 `fp.*` Condition DSL、按 `JA4` 分布式代理池限流、`ferry-waf` 战时加权与 `X-Ferry-Fp-*` 回源风控头透传。
- **单节点 5 万级长连接全生命周期治理 (`ferry-conn`)**：面向 WebSocket (`101 Upgrade`)、AI SSE 流式响应 (`BufferingMode::Streaming`)、出站 `HTTPS CONNECT` 隧道与四层 `L4 TCP/UDP` 的统一长连接底座：内置四级原子准入配额（`Global 50K -> Listener -> ClientIP -> Tenant` + 85% 软水位提前淘汰冷连接）、跨平台 `TCP_NODELAY` & `SO_KEEPALIVE` 半开死链探测、4KB×2 紧凑缓冲 `ManagedRelay`（5 万长连接仅占 ~400MB 缓冲，在途实时刷新双向字节计数）、亚毫秒级按 ID/IP/租户/协议精准强杀（`ferry-ctl conn kill`）及 `/ping -> 503 draining` 零中断滚动摘流（`ferry-ctl conn drain`）。
- **高性能上游连接池 (`HttpKeepAlivePool`)**：Ingress 与 Egress 共享按目标隔离的 LIFO HTTP/1.1 Keep-Alive 连接池，自动启用 `TCP_NODELAY`，并发空闲断连透明重拨，消除高频 TCP 三次握手开销。
- **红蓝对抗与主动纵深防御**：内置 `ferry-waf` 评分引擎、4 级原子安全态势 (`Normal` / `Alert` / `Wartime` / `Lockdown` 0ms 切换)、诱捕蜜罐与 Tarpit 迟滞 (`HoneypotPlugin`)、宿主机防火墙联动 (`ferry-fw`) 以及一键紫队攻防演练 (`ferry-ctl drill`)。
- **生产级控制面 RBAC (`:9090`)**：内置三视图可视化 Dashboard（`/ingress`、`/egress`、`/traces`）与 Prometheus `/metrics`，支持 `Bearer`、`X-Admin-Token` 与 `Basic` 认证及 `admin` / `ops` / `sec` / `auditor` 四角色最小权限隔离（保持 `/ping` 对容器探针免密开放）。
- **零猜测全链路黑匣子 (`ferry-trace` Phase 1 & Phase 2)**：内置 500 条有界环形 `FlightRecorder`、零常态开销实时流式抓包（`GET /api/traces/tap` + `ferry-ctl tap`）、HMAC 签名令牌签发（`ferry-ctl trace-token`）、标准化 `ING_*` / `EGR_*` 原因码计数、RFC 9209 `Proxy-Status`（`Safe` vs `Verbose`）、W3C `Server-Timing` 及多跳 `X-Ferry-Via` 环路检测（`508 Loop Detected`）。

```mermaid
flowchart LR
    subgraph Inbound["Ingress 入站域 (:8080 / :8443)"]
        C["Client / Browser / WS"] --> ING["ferry-ingress<br/>Tenant · Router · WAF · Cache"]
        ING --> UP["ferry-upstream<br/>GSLB · SWRR/WLC · KeepAlivePool"]
        ING -.->|"Async Shadow Diff"| MIR["ferry-mirror"]
    end

    subgraph Outbound["Egress 出站域 (:3128)"]
        A["AI Agent / Service"] --> EGR["ferry-egress<br/>Auth(407) · Domain/Port ACL"]
        EGR --> ESC["ferry-escaper<br/>Anti-SSRF · Direct / ProxyChain"]
    end

    subgraph Control["统一控制面与可观测 (:9090)"]
        ADM["Admin UI & RBAC<br/>admin | ops | sec | auditor"]
        REC["ferry-trace FlightRecorder<br/>Proxy-Status & Server-Timing"]
        AUD["ferry-audit<br/>SHA-256 WORM Chain & ICAP"]
    end

    ING --> REC
    EGR --> REC
    ING --> AUD
    EGR --> AUD
```

---

## 2. Workspace 架构矩阵（20 Crates + 3 Binaries）

| 模块路径 | 职责说明 |
| :--- | :--- |
| `bin/ferry` | 网关主进程二进制（支持 `-c ferry.toml`、`--test` 预检、`SIGHUP` + mtime 零停机 `ArcSwap` 热重载） |
| `bin/ferry-ctl` | 运维与紫队诊断 CLI（`test`、`simulate`、`ping`、`drill`、`trace`、`trace-token`、`tap`、`conn`、`fp`、`cert` 证书与 PKI 管理） |
| `bin/ferry-fw` | 宿主机防火墙联动守护工具（对接 Linux `nftables` / macOS `pf` 下发恶意 IP 封禁） |
| `crates/ferry-core` | 核心上下文 `RequestContext`、`FingerprintInfo`、`ProxyError`、`MetricsStore` 与四级安全态势 `AtomicPosture` |
| `crates/ferry-config` | 双域 TOML Schema、`env://` / `file://` 凭据解析与跨对象引用静态校验器 |
| `crates/ferry-tls` | 统一 TLS 与本地 PKI 引擎（零依赖纯 Rust `ring` ECDSA P-256 Local Root CA 与按需 SNI、X.509 到期剩余天数盘点、入站/出站双向 mTLS 与 `scheme = "https"` 加密回源） |
| `crates/ferry-conn` | 长连接全生命周期治理引擎（5 万级四级并发准入、OS TCP Keepalive、`ConnRegistry` 活跃表、4KB×2 `ManagedRelay`、`TrackedStreamBody`、精准 Kill 与滚动 Drain） |
| `crates/ferry-fingerprint` | 多维被动流量与设备指纹引擎（`PrefixedStream` 零拷贝 `ClientHello` 嗅探、`JA3`/`JA4`/`JA4H`、UA/TLS 伪装与域前置检测、`FpStatsHub`） |
| `crates/ferry-expr` | 预编译类型化路由/插件条件表达式引擎（Condition DSL，请求热路径零字符串解析） |
| `crates/ferry-router` | 反向域名后缀字典树（`DomainTrie`）、路径前缀树、CIDR 最长前缀匹配（IPv4/IPv6 LPM）与 GeoIP 解析 |
| `crates/ferry-transport` | L4 TCP/UDP 流代理、`PROXY protocol v1` 可信真实 IP 提取、以及支持 HTTP/HTTPS 双模复用的 LIFO `HttpKeepAlivePool` 连接池 |
| `crates/ferry-ratelimit` | 多算法限流器（`GCRA`、`TokenBucket`、`SlidingWindow`）、并发连接数闸门与带宽限速 |
| `crates/ferry-waf` | 内置无锁异常评分 WAF（SQLi / XSS / Path Traversal / SSRF / Scanner 检测 + 战时态势自动提级） |
| `crates/ferry-cache` | L1 内存 + L2 磁盘多级 HTTP 缓存、Singleflight 并发回源合并、`stale-while-revalidate` 与精准 Purge |
| `crates/ferry-audit` | 合规审计引擎（敏感 Header 脱敏、SHA-256 防篡改哈希链 JSONL、异步 ICAP `REQMOD` 与出站离境统计） |
| `crates/ferry-trace` | `FlightRecorder` 环形黑匣子、RFC 9209 `Proxy-Status`、W3C `Server-Timing` / `traceparent` 与 HMAC `X-Ferry-Trace` |
| `crates/ferry-mirror` | 异步零阻塞多目标流量镜像、条件过滤、Shadow Header 净化与主/影响应实时 Shadow Diff |
| `crates/ferry-plugin` | 统一有序生命周期插件管线（`ip_acl`、`auth`、`rate_limit`、`waf`、`honeypot`、`headers`、`rewrite`、`redirect`、`tag`） |
| `crates/ferry-upstream` | 入站上游池（BFE 两级 `GSLB -> SubCluster`、`BLACKHOLE` 抛流、`SWRR`/`WLC`/`ConsistentHash`、主动健康检查） |
| `crates/ferry-ingress` | 入站 HTTP/1.1、HTTP/2、TLS 与 WebSocket `101 Upgrade` 流量调度器及路由仿真器 |
| `crates/ferry-escaper` | 出站逃逸器（Anti-SSRF DNS 校验、`Direct` 源地址绑定、多跳 `ProxyChain` 级联 `CONNECT` 透传） |
| `crates/ferry-egress` | 出站 `HTTP CONNECT` 隧道、明文 HTTP 正向代理、按域名 Selective HTTPS MITM + AI Prompt DLP（含 Apple 证书固定三道豁免护栏）及策略仿真器 |
| `crates/ferry-proxy` | 双域运行时编排器 `FerryEngine`、内嵌三视图 Admin Dashboard 与四角色 RBAC 网关 |

---

## 3. 5 分钟快速上手

### 方式 A：本地 Rust 编译运行

```bash
# 1. 编译二进制 (ferry, ferry-ctl, ferry-fw)
cargo build --bins

# 2. 校验示例配置与运行全量测试
./target/debug/ferry -c examples/ferry.toml --test
cargo test

# 3. 启动网关（Ingress HTTP :8080 + 零配置 HTTPS :8443 | Egress :3128 | Admin Dashboard :9090）
./target/debug/ferry -c examples/ferry.toml

# 4. 一键导出内置 Local Root CA 并免 `-k` 测试 HTTPS + HTTP/2 + TLS JA4 指纹
./target/debug/ferry-ctl cert export-ca --admin 127.0.0.1:9090 -o ferry-local-ca.crt
curl --cacert ferry-local-ca.crt -v https://127.0.0.1:8443/ping -H "X-Ferry-Trace: 3"
```

### 方式 B：Docker Compose 一键拉起双域多机房拓扑

容器镜像采用 `rust:1-bookworm` + `musl-tools` 静态编译，运行于极简无 Shell 的 `airdb/rustbox` 基座（支持 `linux/amd64` 与 `linux/arm64`）：

```bash
# 启动 Ferry + 北京/上海/Shadow 三个模拟上游集群
make up

# 可选：连同 Prometheus (:9091) 可观测栈一起启动
make up-obs

# 执行冒烟检查
make smoke
```

启动后即可浏览器访问 **`http://127.0.0.1:9090`** 打开内置三视图控制台（Ingress / Egress / FlightRecorder Traces）。

---

## 4. 常用验证与排障命令速查

### 4.1 Ingress 路由仿真、灰度流量与 WebSocket 隧道
```bash
# CLI 离线仿真 Tenant + Geo + Condition DSL 路由匹配轨迹
./target/debug/ferry-ctl simulate \
  -c examples/ferry.toml \
  --host api.example.com \
  --path /v1/orders \
  --ip 203.0.113.10 \
  -H "X-Canary: true"

# 发送灰度请求并开启 X-Ray 阶段计时诊断
curl -i http://127.0.0.1:8080/v1/orders \
  -H "Host: api.example.com" \
  -H "X-Canary: true" \
  -H "X-Ferry-Trace: 1"
```

### 4.2 Egress 正向代理与 `Server-Timing` 全链路耗时拆解
```bash
# 通过 Egress (:3128) 出网并打印各阶段微秒级耗时 (dns_resolve / anti_ssrf / escaper_dial / http_forward)
curl -x http://127.0.0.1:3128 http://ifconfig.io -v -H "X-Ferry-Trace: 1"

# 根据响应头中的 X-Request-Id 查看单跳或多跳级联瀑布树
./target/debug/ferry-ctl trace <X-Request-Id> --admin 127.0.0.1:9090

# 签发公网安全 HMAC-SHA256 诊断令牌 (X-Ferry-Trace: ts=...,sig=...)
./target/debug/ferry-ctl trace-token --secret "env://FERRY_TRACE_SECRET"

# 开启带 TTL 自动过期的实时流式抓包 (无需客户端改 Header，0 常态开销)
./target/debug/ferry-ctl tap --admin 127.0.0.1:9090 --direction egress --ttl-secs 30
```

### 4.3 紫队自动化攻防演练 (`ferry-ctl drill`) 与一键战时切换
```bash
# 回放 7 类安全向量（基线探针、SQLi、路径穿越、蜜罐诱捕、Egress 恶意域名、云元数据 SSRF）并输出评分卡
./target/debug/ferry-ctl drill \
  --ingress-addr 127.0.0.1:8080 \
  --egress-addr 127.0.0.1:3128

# 0ms 原子切换安全态势 (normal | alert | wartime | lockdown；可选 kill_existing=true 一键清退存量长连接)
curl -X POST http://127.0.0.1:9090/api/security/posture \
  -H "Content-Type: application/json" \
  -d '{"posture":"wartime"}'

# 查看活跃长连接表 (WebSocket / SSE / CONNECT / L4)、按 IP/租户在途强杀、滚动发版优雅摘流
./target/debug/ferry-ctl conn stats --admin 127.0.0.1:9090
./target/debug/ferry-ctl conn ls --admin 127.0.0.1:9090 --sort bytes
./target/debug/ferry-ctl conn kill --admin 127.0.0.1:9090 --ip 203.0.113.45
./target/debug/ferry-ctl conn drain --admin 127.0.0.1:9090

# 查看全站 TLS JA4 / HTTP JA4H 指纹分布、客户端家族占比与伪装异常统计
./target/debug/ferry-ctl fp stats --admin 127.0.0.1:9090
```

### 4.4 Admin 控制面四角色 RBAC (`[admin]`)
在 `ferry.toml` 中开启 `[admin] require_auth = true` 后，`:9090` 按角色执行严格权限分离（`GET /ping` 始终免密供容器健康检查使用）：

| 角色 (`role`) | 允许的操作范围 | 禁止的操作 (`403 Forbidden`) |
| :--- | :--- | :--- |
| `admin` | 全部读写 API、态势切换、长连接强杀/摘流、缓存清理、仿真与指标查看 | 无 |
| `ops` | 全部只读查询 + `POST /api/cache/purge` + `POST /api/conns/kill` + `POST /api/conns/drain` + 仿真 + 清理 Trace/Mirror | `POST /api/security/posture`（禁止越权切战时态势） |
| `sec` | 全部只读查询 + `POST /api/security/posture` + `POST /api/conns/kill`（应急阻断恶意长连接）+ 仿真 + 清理 Trace | `POST /api/cache/purge`、`POST /api/conns/drain`、`DELETE /api/mirror/diffs` |
| `auditor` | 严格只读（仅允许 `GET` / `HEAD` 查看审计链、活跃长连接、指标、黑匣子与拓扑） | 所有 `POST` / `DELETE` 接口 |

---

## 5. Makefile 常用目标

| 命令 | 说明 |
| :--- | :--- |
| `make build` / `make release` | 编译 Debug / Release 二进制（`ferry`、`ferry-ctl`、`ferry-fw`） |
| `make test` / `make test-unit` | 运行全量测试（含 E2E）或纯内存单元测试 |
| `make check-config` | 预检 `examples/ferry.toml` 语法、引用完整性与 Condition DSL |
| `make simulate` | 执行本地灰度路由仿真 |
| `make tree` | 查看排除 `target/` 后的项目两级目录结构 |
| `make up` / `make down` | 启动 / 销毁 Docker Compose 双域演示集群 |
| `make reload` | 容器内预检配置并发送 `SIGHUP` 执行零停机热重载 |

---

## 6. 变更记录与许可

- 版本演进日志请参阅 [changelog/README.md](changelog/README.md)。
- License: `Apache-2.0`
