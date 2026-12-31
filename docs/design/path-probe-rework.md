# 路径探测重构：真实路径探测 + 降级判定修正

- 状态：设计稿（待评审）
- 日期：2026-11-30
- 关联事故：coding-vm（10.240.0.4）↔ cuihaitao（10.240.0.8）UDP 路径黑洞，`p2p_direct` 假直连持续 5000+ 轮决策不降级
- 关联任务：A（对端可达性上报 hub）、C（临时回中继止血，进行中）

---

## 1. 背景：三层判定各自豁免，叠加成系统性盲区

事故复盘（2026-12-30，两侧同步 tcpdump + 计数采样实锤）：

1. 我 → coding-vm 的 UDP（endpoint `114.86.101.169:58687`）数据包在对侧**完全不可见**，ping 100% 丢包数小时；
2. 同 NAT、同公网出口的 imac（59582 端口）完全正常 → 路径性问题，非整机故障；
3. `peer dial` 仍报 `ok: direct link established`（`DirectPending` 也计入成功）。

代码层根因（三层各自有"这不算失败"的豁免）：

### 1.1 probe 探的不是这条路

`crates/meshlet-network/src/probe.rs::probe_round` → `default_transport(ip)` 对**候选面的 underlay 公网 IP 发子进程 `ping`（ICMP）**，`EndpointCandidate.port` 不参与。NAT 公网 IP 的 ICMP echo 通常被丢 → 窗口从第一拍起注定全丢，且测的与 UDP 58687 路径无关。

### 1.2 全丢窗口被"无基线豁免"永久豁免

`is_degraded`（probe.rs）：窗口样本 ≥ 3 **且 median 为 None**（从未成功）→ 永远 `false`。该豁免本意是防样本太少误判，但把"窗口满是显式 `Lost`"与"窗口没读数"混为一谈——只有 `< LAST_LOST_TOLERANCE(3)` 样本的短窗口分支才判全丢降级。

实锤：事故机决策日志 coding-vm **5745 条事件 `degraded:false` 无一例外**，`probe_window` 全部为 `L,L,...,L loss=100% med=Nonems`。

### 1.3 握手分类接棒但一直在抖

握手 initiation 小包能到对侧（tcpdump 实锤）但响应不回，握手年龄在 12s ↔ 585s 反复横跳，不断穿过 `DIRECT_HEALTH_WINDOW_SECS = 240` → demote/promote 循环（imac 日志可见 `14 consecutive demotes, cooling 749s`）。shadow policy 在直连态下 relay 无质量窗口 → `hold: candidate relay not eligible (unknown)`，回落中继被拦；`TrafficEvidence::Frozen` 明文"silence is not failure"，第三条证据链也豁免。

---

## 2. 目标

1. **探真实路径**：探测目标 = 当前 active endpoint 的 (ip, port)，协议能反映数据面真实可达性，而非 ICMP 打 underlay IP；
2. **修正降级语义**：显式测量的全丢 = 失败；只有"没测到"才豁免；
3. **探测方式统一封装**：一种 trait、多种 transport、按场景自动选择，消灭三套散装口径（子进程 ping / WG 握手分类 / 计数器各判各的）；
4. （任务 A 范围，另稿）探测结果上报 hub 聚合成可达性矩阵。

**非目标**：不改 SEL-002 换面策略、不改打洞逻辑、不改 hub 中继切换（decide_relay 已有）。

---

## 3. 开源选型

| 能力 | 选型 | 理由 |
|---|---|---|
| ICMP | **surge-ping 0.9**（MIT，500 万下载，184 crate 引用，2026-09 仍在发版） | tokio 原生异步；单 socket 复用多目标（agent 目标数 = peers × candidates，几十个，开销可忽略）；Linux 免 root（DGRAM 优先）；替代当前子进程 `ping -n 1 -w 1000`（无进程创建开销、无 PATH/locale 依赖） |
| TCP | tokio `TcpStream::connect` + timeout | 零新依赖；探测候选面的业务端口（22/3389）作 ICMP 被墙时的兜底证据 |
| UDP / WG 真路径 | **自研**（新模块） | 唯一能验证 `ip:port` UDP 映射的手段；meshlet 已有 WG 密钥、帧编解码、时间戳 nonce 逻辑可复用；无现成 crate 覆盖"WireGuard 握手探测"语义 |
| Windows ICMP | （可选二期）`windows` crate `IcmpSendEcho` | 若 surge-ping 在 Windows 网卡枚举/权限上有坑，降级回退路径 |

依赖预算：新增 `surge-ping`（传递依赖 tokio/socket2/pnet——后两者已在树中或轻量）。

---

## 4. 设计

### 4.1 统一探测抽象（封装点）

```rust
// crates/meshlet-network/src/transport.rs（新模块）

/// 探测目标：一条候选面的完整坐标（underlay ip + 端口 + 场景）
pub struct ProbeTarget {
    pub public_key: String,
    pub candidate: EndpointCandidate,   // ip, port, kind(Lan/Public/...)
    pub layer: ProbeLayer,              // 探哪一层
}

pub enum ProbeLayer {
    /// 候选面 underlay 直通（打洞质量、NAT 映射）
    Underlay,
    /// overlay 地址经隧道（端到端数据面）
    Overlay(Ipv4Addr),
}

/// 统一 transport：所有探测方式实现同一 trait
#[async_trait]
pub trait ProbeTransport: Send + Sync {
    fn name(&self) -> &'static str;
    /// 单次探测：成功返回 RTT(ms)，失败返回 Err（= Lost 样本）
    async fn probe(&self, target: &ProbeTarget) -> Result<u64, ProbeError>;
    /// 该 transport 是否适用于此目标（协议能力/权限预检）
    fn supports(&self, target: &ProbeTarget) -> bool;
}
```

实现族：

| 实现 | 协议 | 适用 | 说明 |
|---|---|---|---|
| `IcmpTransport` | ICMP echo（surge-ping） | LAN 面、overlay 地址、公网 IP 基线 | 免进程；Linux DGRAM 免 root |
| `TcpConnectTransport` | TCP connect | `kind` 端口已知（22/3389）或 overlay 业务端口 | ICMP 全丢时的降级证据（**成功 = 路径活，但不等于 UDP 映射活**，证据标注 `via: tcp`） |
| `WgHandshakeTransport` | WG initiation → 握手响应 | **Public 面、当前 active endpoint 的 (ip, port)** | 真路径探测：复用本机 WG 私钥签名 nonce，对 `candidate.ip:candidate.port` 发 handshake initiation，对侧 WG 响应即 RTT。**这是修复 58687 盲区的关键 transport** |
| `OverlayIcmpTransport` | ICMP → overlay IP | 数据面端到端 | 走隧道，验证"ping 对端 overlay 通不通"（事故中人类用户的实际动作） |

**选择策略**（一个纯函数，替代散落的 if）：

```
ProbeLayer::Overlay(ip)     → IcmpTransport(overlay)        // 隧道内 ICMP
ProbeLayer::Underlay:
  kind == Lan              → IcmpTransport
  kind == Public + active  → WgHandshakeTransport (首选) + IcmpTransport (并行基线)
  kind == Public + 非 active → IcmpTransport (只做旁证，不进 active 判定)
  ICMP 全丢且端口已知      → TcpConnectTransport (兜底证据)
```

**窗口归属**：样本仍按 `(public_key, candidate)` 归窗（兼容 SEL-002/003 消费方），但样本记录附带 `via: icmp|tcp|wg|overlay` 字段，决策日志与 hub 上报可区分证据来源。

### 4.2 `is_degraded` 语义修正

```rust
// 修正前（现状）：
//   samples >= 3 && median == None → false   // 全丢也豁免 ← BUG
// 修正后：
let all_lost = !samples.is_empty() && samples.iter().all(|s| matches!(s, Lost));
if samples.len() < min_samples.max(1) {
    return false;                    // 年轻窗口/空窗口：豁免（原样保留）
}
if all_lost {
    return true;                     // ★ 显式全丢 = 数据不是没数据，判降级
}
// 其余分支（loss_spike / 尾部连续 Lost / RTT 阈值）不变
// median == None 且非全丢（混合样本）不可能：有任一 Rtt 则 median 存在，
// 故原 no-baseline 分支被 all_lost 分支完全覆盖，删除。
```

配套修正：

- **`LAST_LOST_TOLERANCE` 短窗口分支**与新语义合并（全丢统一判定，不再区分窗口长短）；
- **文档注释同步**：`is_degraded` 的 "real death is owned by the handshake-age classify" 哲学修正为 "显式全丢由 probe 判死；握手分类作为独立佐证，不再独占裁判权"；
- **握手分类去抖**：demote 需要连续 `N=3` 轮 stale（跨轮计数，`RecoveryGate` 对称结构已有，复用），单次穿越 240s 不触发，切断 demote/promote 循环；
- **直连态 relay 证据缺口**（shadow hold 的根因之一）：直连态下也允许 relay 路径维护一个轻量探测窗口（overlay ICMP 经 hub 中继目标 = hub 地址），使 "current dead → fallback relay" 规则能拿到 live 的 relay 证据。

### 4.3 配置（`[dataplane.probe]` 扩展）

```toml
[dataplane.probe]
enabled = true                 # 已有
# 新增（均有默认值，不写 = 行为兼容）：
transport = ["wg", "icmp", "tcp"]   # 启用的 transport 顺序（探测优先级）
active_endpoint_probe = true        # 对 active endpoint 启用 wg 真路径探测
overlay_icmp = true                 # overlay 端到端 ICMP 探测
demote_streak = 3                   # 连续 stale 轮数才 demote
```

`RawProbeConfig` / `ProbeConfig` / tray 设置页字段同步扩展（TS/Rust 双端契约测试自动校验字段名）。

### 4.4 数据流（改造后一轮）

```
reconcile_direct (30s 节流，已有)
  ├─ 构造 ProbeTarget 列表（候选面 × layer，4.1 策略选择 transport）
  ├─ probe thread 异步探测 → 样本带 via 标注入窗
  ├─ degraded = probe.degraded_map(current)        ← 4.2 修正后：全丢=true
  ├─ handshake demote 需连续 3 轮 stale            ← 去抖
  └─ demote → 回中继（Relay 有 overlay ICMP 窗口证据，shadow 可判 live）
       └─ [任务 A] 探测摘要随心跳上报 hub（另稿细化）
```

---

## 5. 测试计划

| # | 用例 | 断言 |
|---|---|---|
| T1 | `is_degraded`：窗口 20 个全 `Lost` | **修正前 false → 修正后 true**（回归事故场景） |
| T2 | `is_degraded`：空窗口 / 2 样本 | 仍 false（年轻窗口豁免不回归） |
| T3 | `is_degraded`：混合样本 loss≥0.2 | true（原行为不变） |
| T4 | `IcmpTransport` 对 localhost | RTT < 1000ms 成功 |
| T5 | `WgHandshakeTransport` 对测试 WG socket | 收到 handshake response 记 RTT；超时记 Lost |
| T6 | transport 选择纯函数 | Lan→icmp、Public active→wg 优先、非 active→icmp 旁证 |
| T7 | demote 去抖：连续 2 轮 stale + 1 轮 fresh | 不 demote；连续 3 轮 stale → demote |
| T8 | 直连黑洞集成（netns/双节点） | 全丢窗口 3 轮内 demote 回中继，`peers` mode 变 `hub_relay`，overlay ping 恢复 |
| T9 | 现有 probe/SEL-002/SEL-003 测试全绿 | 无行为回归（除 T1 故意翻转） |

门禁：`cargo fmt --check`、五 crate `clippy -D warnings -A unknown-lints`、`tsc -b`、oxlint。

---

## 6. 分期

- **P0（本稿范围，1+2）**：`ProbeTransport` 抽象 + ICMP(surge-ping)/TCP/WG 三实现 + 选择策略；`is_degraded` 全丢语义修正；握手 demote 去抖；直连态 relay 探测窗口。验收 = 事故场景 T1/T8 通过。
- **P1（任务 A 另稿）**：探测摘要上报 hub、可达性矩阵 API、tray/控制台展示、自动降级闭环对外可见。
- **P2（可选）**：Windows `IcmpSendEcho` 原生实现替换 surge-ping（若实测有网卡枚举问题）；TCP 兜底进主动判定。

## 7. 风险

| 风险 | 缓解 |
|---|---|
| surge-ping Windows 权限/网卡行为差异 | 保留子进程 ping 作为 `CmdPingTransport` 回退（配置可切）；CI windows-latest 跑 T4 |
| WG 握手探测对侧需响应（对侧 WG 必须在线） | 仅对 active endpoint 启用；对侧离线本来就该 demote，语义正确 |
| 全丢判降级在"ICMP 被普遍拦截"环境误伤 | Public 面 active 首选 WG transport（不依赖 ICMP）；ICMP 只是旁证不单独定罪 |
| demote 去抖延迟真死回落 | 3 轮 × 30s ≈ 90s 上限，可配置；比当前"永远不回落"是严格改善 |
