# 对端可达性上报与可达性矩阵（PROBE-REPORT-P1）

- 状态：设计稿（待评审）
- 日期：2026-12-30
- 依赖：`docs/design/path-probe-rework.md`（P0：ProbeTransport 抽象 + `is_degraded` 修正 + demote 去抖）
- 关联任务：todo.md `PROBE-REPORT-P1`（= 任务 A）
- 关联事故：coding-vm（10.240.0.4）↔ cuihaitao（10.240.0.8）数据面黑洞，"握手过 ≠ 数据面通"全局不可见

---

## 1. 现状盘点与缺口

### 1.1 现有上报通道

| 通道 | 载体 | 内容 | 持久化 | 缺陷 |
|---|---|---|---|---|
| 心跳 `POST /api/v1/agent/heartbeat` | `direct_links: Vec<DirectLinkStatus>`（§12.3） | 每 peer 的 `link_state`/握手年龄/rtt/candidates/punch | **仅内存**（`DeviceDirectState.links`，hub 重启即失） | 口径是握手+本机 probe 摘要，无"对端数据面实测"；无历史 |
| 心跳 netcheck（NET-DIAG-4） | `netcheck_backlog` + `netcheck_reports` 批量 + `netcheck_ack` | **单机自检** verdict（healthy/degraded + findings） | `netcheck_runs` 时间序 + `netcheck_current` | 自检是"我自己的网络好不好"，不是"我到你通不通" |
| 心跳 `devices.last_handshake_at/dataplane_evidence` | 单字段 | 本机最后握手 | `devices` 表 | 握手 ≠ 数据面（事故核心教训） |
| 本地 `direct-peers.json` | agent 状态目录 | 本机视角直连表 | 本机 | hub/其他节点完全看不到 |

**结论**：hub 手里没有任何"两两可达"数据。事故里 coding-vm 连续 5745 轮 probe 全丢，imac 的 demote 风暴 14 连击——这些都只在各自机器的日志里，控制台看 `direct_links` 仍是握手口径的绿。

### 1.2 五个缺口（对应 todo 规格 1)–5)）

1. **探测结果不出本机**：P0 修好 `ProbeTransport` 后，真实路径的 ok/rtt/loss/via 仍只进本机窗口与 `direct-peers.json`；
2. **hub 无持久的对端探测表**：`direct_links` 内存态，重启即失、无时间序、无法回答"昨天夜里谁到谁断过"；
3. **无可达性矩阵 API**：tray/控制台无法展示"谁到谁通、谁到谁走中继"；
4. **降级闭环只在单机**：demote/promote 由握手年龄驱动，数据面实测失败（is_degraded）在 P0 修正后仍未接入状态机，且降级原因不外传；
5. **`peer dial` 口径撒谎**：`verdict.rs::dial_verdict` 把 `DirectPending`（刚发起打洞、数据面未验证）算 `ok=true`，事故中误报 `direct link established`。

### 1.3 兼容性硬约束

- `HeartbeatRequest` 带 `#[serde(deny_unknown_fields)]`（`apps/server/src/agent.rs:305`）——往心跳里**新增字段**会让旧 hub 整包拒收，agent 心跳从此全挂（presence 中断，比丢探测数据严重得多）。netcheck 已踩过这个坑（文档注释承认"agent then stops sending"，靠 hub 先行发版兜底）。
- 因此 P1 的上报**不走心跳字段**，走独立接口（见 §3）；失败只丢探测数据，永不威胁 presence。
- `DirectLinkStatus` / `DirectPeerView` 加字段必须 `#[serde(default)]`（旧 agent 不发、旧 hub 不认，双向静默降级）。

---

## 2. 目标 / 非目标

**目标**

1. agent 把 P0 探测窗口的**真实路径实测结果**（ok / rtt / loss / via / 样本数）+ 当前链路状态（link_state / 降级原因）周期上报 hub，落库；
2. hub 聚合 **N×N 可达性矩阵** API：谁到谁直连通、谁到谁死、谁到谁走中继、谁没上报；
3. 闭环：连续 N 轮数据面实测失败 → agent 自动 demote 回 hub 中继（带原因），恢复后自动升回；原因随上报外传，tray/控制台可见；
4. `peer dial` 口径收紧：只有 `Direct`（数据面已验证）算 `ok`。

**非目标**

- 不改打洞/换面策略（SEL-002）、不改 hub 中继判定（decide_relay）；
- 不把 `direct_links` 内存态搬进数据库（它继续服务控制台实时视图；矩阵的数据源是本稿的持久表）；
- 不做跨网络（network 之间）的矩阵；
- 不在 P1 做探测调度的跨机协调（每台机器独立按自己的 30s 节奏探）。

---

## 3. 上报口径（agent → hub）

### 3.1 通道选型：独立接口，不进心跳

```
POST /api/v1/agent/peer-probes          # agent token 鉴权，与 heartbeat 同一中间件
```

理由：
- **绕开 `deny_unknown_fields`**：探测上报失败的爆炸半径 = 丢几行探测数据；心跳失败 = presence 中断；
- **节拍独立**：探测 30s/轮（`DIRECT_PROBE_INTERVAL_SECS`），心跳有自己的节奏，互不拖累；
- **可批量可 ack**：完全复刻 NET-DIAG-4 的 ledger + ack 协议（`netcheck_backlog`/`netcheck_reports`/`netcheck_ack` 三件套，`apps/server/src/agent.rs:566` `store_heartbeat_netchecks` 同款语义）。

### 3.2 报文结构

```jsonc
// POST /api/v1/agent/peer-probes
{
  "reports": [
    {
      "report_id": "01J...",            // ULID，ack 键；hub 幂等去重（同 id 只落一次）
      "dst_device_id": "dev-coding",    // 主键用 device_id（overlay IP 会变，不能做键）
      "dst_public_key": "z+...",        // 展示/回退：旧 hub 无 device 映射时按公钥对齐
      "dst_virtual_ipv4": "10.240.0.4", // 展示用
      "path": "direct",                 // direct | relay —— 本机当前实际走的路
      "ok": false,                      // 该 path 数据面最近窗口实测；null = 窗口无读数
      "rtt_ms": null,                   // 窗口中位数
      "loss_rate": 1.0,                 // 0.0..=1.0
      "via": "icmp",                    // icmp | tcp | wg_handshake | overlay_icmp（P0 transport 名）
      "samples": 8,                     // 窗口样本数（<3 时 hub 侧应降级为弱证据）
      "link_state": "direct",           // direct | direct_pending | relay（状态机现值）
      "degraded_reason": "data-plane probe failed: loss=100% via=icmp, 3 consecutive rounds",
      "probed_at": "2026-12-30T11:59:00Z"  // 采集时刻（agent 时钟，RFC3339）
    }
  ]
}
// 200 → { "ack": ["01J..."], "accepted": 1, "rejected": [] }
```

字段语义要点：

| 字段 | 口径 |
|---|---|
| `path` + `ok` | **cell 的主判据**。`path=direct` 时 `ok` 是 P0 窗口对 active endpoint 的实测（真实路径）；`path=relay` 时 `ok` 恒为 null（中继通断由 hub 在线态表达，agent 不探中继） |
| `via` | 样本来源 transport，P0 `ProbeTransport::name()`。事故里正是"icmp 打 underlay IP 测不到 UDP 路径"的教训——矩阵要能按 via 解释证据强度 |
| `samples` | P0 窗口样本数。`< 3`（`LAST_LOST_TOLERANCE`）是弱证据，hub 聚合时标 `weak` |
| `link_state` | 状态机现值；`direct_pending` + `ok=false` = 事故形态（打洞挂着但数据面死） |
| `degraded_reason` | P1 闭环（§6）demote 时填；恢复后置 null。字符串直传，不建枚举（原因文案会迭代，避免 hub/agent 枚举同步地狱） |
| `ok=null` | 窗口无读数（P0 修正后 `is_degraded` 的"没测到"分支）→ hub 侧 cell = `unknown`，**绝不等于失败** |

### 3.3 节流与本地队列

- **触发**：状态/数值变化即报 + **60s 兜底全量**（防"没变化就永远不报"导致 hub 侧 age 永远新鲜的假象——变化即报省流量，兜底全量让 staleness 可观测）；
- **本地队列**：复用 netjournal ledger 模式，落 `{state_dir}/peer-probes-ledger.jsonl`（append + id）；hub 不可达时持续排队，重连后按 `report_id` 幂等重排；
- **容量**：ledger 上限 4096 行，超出丢最旧（探测是时序数据，旧读数无价值）；
- **失败隔离**：`/peer-probes` 返回 404/405（旧 hub）→ 打一次 warn 后**熔断**（标记 capability=false），仅当 `HeartbeatResponse.server_version` 变化才重试；绝不在每个心跳周期撞 404；
- **负载估算**：N 台在线、每台 P 个 peer、60s 兜底 → 每分钟 N×P 行 upsert（同主键）。20 台×10 peer = 200 行/分钟，SQLite 单表 upsert 可忽略；时间序 runs 另有保留策略（§4.2）。

### 3.4 与心跳 `direct_links` 的分工

| | `direct_links`（现状，保留） | `peer_probe_reports`（本稿新增） |
|---|---|---|
| 语义 | 我的链路状态实时视图（握手口径 + 本机 probe 摘要） | 数据面实测证据（P0 真实路径）+ 状态 + 降级原因 |
| 持久化 | 否（内存） | 是（current + runs） |
| 消费方 | 控制台设备页/拓扑实时渲染 | 矩阵 API、历史回溯、降级原因展示 |
| 关系 | 互补不替代；`degraded_reason` 两边都挂（同一来源） | |

---

## 4. hub 存储

### 4.1 表结构（migration `029_peer_probe_reports.sql`）

```sql
-- 最新一格（矩阵直接读这张）：每 (src, dst) 一行，upsert。
CREATE TABLE peer_probe_current (
    network_id      TEXT NOT NULL REFERENCES networks(id),
    src_device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    dst_device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    path            TEXT NOT NULL,          -- direct | relay
    ok              INTEGER,                -- 1 | 0 | NULL(无读数)
    rtt_ms          INTEGER,
    loss_rate       REAL,
    via             TEXT,                   -- icmp | tcp | wg_handshake | overlay_icmp
    samples         INTEGER NOT NULL DEFAULT 0,
    link_state      TEXT NOT NULL,          -- direct | direct_pending | relay
    degraded_reason TEXT,                   -- NULL = 未降级
    probed_at       TEXT,                   -- agent 采集时刻
    reported_at     TEXT NOT NULL,          -- hub 收到时刻（排序/新鲜度用它）
    PRIMARY KEY (network_id, src_device_id, dst_device_id)
);
CREATE INDEX idx_peer_probe_current_dst ON peer_probe_current(network_id, dst_device_id);

-- 时间序（回溯"昨天谁到谁断过"）：追加写，保留策略见 4.2。
CREATE TABLE peer_probe_runs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id       TEXT NOT NULL REFERENCES networks(id),
    src_device_id    TEXT NOT NULL,
    dst_device_id    TEXT NOT NULL,
    path             TEXT NOT NULL,
    ok               INTEGER,
    rtt_ms           INTEGER,
    loss_rate        REAL,
    via              TEXT,
    samples          INTEGER NOT NULL DEFAULT 0,
    link_state       TEXT NOT NULL,
    degraded_reason  TEXT,
    probed_at        TEXT,
    reported_at      TEXT NOT NULL
);
CREATE INDEX idx_peer_probe_runs_net ON peer_probe_runs(network_id, id);
```

- **键用 device_id 不用 overlay IP**（todo 草案写的 `dst_overlay_ip` 改掉：IP 会漂移，公钥/设备 ID 才稳定；IP 只做展示列——若 dst 尚未注册（只有公钥），行先按公钥落 runs、不进 current，待设备对齐后补）；
- 时钟偏移沿用 netcheck 规则：`collected_at` 超前 `reported_at` 5 分钟以上时以 `reported_at` 排序（`020_netcheck_current.sql` 同款 `julianday` 表达式）；
- 设备删除级联清 current（`ON DELETE CASCADE`），runs 保留（审计）。

### 4.2 写入与保留

- 心跳路径旁的 per-network 写闸（`network_write_lock`）复用，upsert current + 批量 insert runs；
- **幂等**：`report_id` 去重——hub 维护最近 N 个 id 的内存 LRU（1024）+ "同 (src,dst,probed_at) 已存在" 落库兜底；
- **保留**：runs 每次批量写入后顺手 prune：保留每 network 最新 10000 行 **且** 7 天（双条件先到先剪，`prune_netcheck_runs` 同款）；current 永久保留（每格一行，N² 上限，无增长压力）。

---

## 5. 矩阵 API（hub → 控制台/tray）

### 5.1 端点

```
GET /api/v1/networks/{network_id}/peer-probes/matrix?stale_after_secs=180
```

鉴权与现有 `GET .../netcheck` 聚合同级（网络成员可见）。响应：

```jsonc
{
  "generated_at": "2026-12-30T12:00:00Z",
  "stale_after_secs": 180,
  "devices": [
    { "device_id": "dev-cui",  "name": "cuihaitao", "virtual_ipv4": "10.240.0.8", "online_state": "online" },
    { "device_id": "dev-code", "name": "coding-vm", "virtual_ipv4": "10.240.0.4", "online_state": "online" }
  ],
  "cells": [
    {
      "src_device_id": "dev-cui",  "dst_device_id": "dev-code",
      "state": "direct_dead",      // 见 5.2 状态表
      "path": "direct", "ok": false, "rtt_ms": null, "loss_rate": 1.0,
      "via": "icmp", "samples": 8, "weak": false,
      "link_state": "direct",
      "degraded_reason": "data-plane probe failed: loss=100% ...",
      "probed_at": "...", "age_secs": 31, "stale": false
    }
  ]
}
```

- **单向格子**：`(src,dst)` 只来自 src 自己的上报——非对称 NAT 下 A→B 死而 B→A 通是真实存在的，**永不合并成无向格**；
- 未覆盖的对（src 没报过）→ 前端按 `unknown` 渲染（cells 里缺行即 unknown，API 不虚构行）；
- `age_secs` 以 `reported_at`（hub 时钟）计，避免 agent 时钟漂移污染新鲜度。

### 5.2 cell 状态推导（hub 侧纯函数，按序短路）

| 序 | 条件 | state | 说明 |
|---|---|---|---|
| 1 | dst 在线态 ≠ online（或 src 自己离线无新报） | `peer_offline` | 离线不是路径失败，不能染红 |
| 2 | 无 (src,dst) 行，或 `age_secs > stale_after_secs` | `unknown` | 没报/过期 = 没证据 |
| 3 | `path = relay` | `relay` | 走中继（灰蓝）；`degraded_reason` 非空时角标显示"因 X 降级" |
| 4 | `path = direct` 且 `ok = 1` | `direct_ok` | 绿 |
| 5 | `path = direct` 且 `ok = 0` | `direct_dead` | **红**——事故格子就是它 |
| 6 | `path = direct` 且 `ok IS NULL` | `unknown` | P0 语义：无读数 ≠ 失败 |
| 7 | （附）`samples < 3` | 上述 state 不变，`weak = true` | 弱证据标注，UI 加虚线/问号 |

`stale_after_secs` 默认 **180s**（6 个探测轮）：探测 30s/轮、上报变化即报+60s 兜底，正常 age < 60s；180s 意味着连续 2–3 次上报失败才判过期——既不被单次抖动闪灰，也远小于验收要求的 10 分钟。

### 5.3 展示层

**控制台**（`console/`）：
- 诊断页新增「可达性矩阵」块（`PeerMatrixBlock`）：N×N 表，行=src、列=dst，格色：绿 `direct_ok` / 红 `direct_dead` / 灰蓝 `relay` / 虚线灰 `unknown` / 淡出 `peer_offline`；悬停 tooltip 显示 rtt/loss/via/samples/age/降级原因；`weak` 格加 ⚠ 角标；
- 设备页 `DevicesSection` / `DirectPeersBlock`：`degraded_reason` 非空时在该 peer 行下挂一行小字「已降级：…」；
- 现有拓扑/仪表盘不改口径（仍走 `direct_links`），避免一次改动两个消费面。

**tray**：
- `DirectPeerView` 新增 `#[serde(default)] degraded_reason: Option<String>`（来源：`direct-peers.json`，agent 写入时带上）；直连子菜单在 `hub_relay` 项下显示「已降级：数据面探测连续失败」；
- 直连列表增加一列实测 loss（来自 P0 窗口，已有 `rtt_ms`/`rtt_source` 旁挂）。

**CLI**：
- `meshlet-cli net matrix`（可选，P1d）：终端渲染同一张矩阵（ASCII 色块），排障时不依赖浏览器。

---

## 6. 自动降级闭环（规格 4)

### 6.1 状态机接入点

P0 已交付：`is_degraded` 修正（显式全丢 = 失败）+ demote 去抖（连续 3 轮 stale 才动手）。P1 把它接进 `presence/p2p/link.rs::on_probe` 的输入侧：

```
Relay ──(decision 可行)──▶ DirectPending ──(握手 ≤180s)──▶ Direct
  ▲                            │                             │
  │        尝试耗尽 (max_attempts)▼                             ▼ 连续 N=3 轮
  └────────────── Demote ◀──────────────────── is_degraded=true（数据面实测）
                  │
                  ▼
        reconcile_direct 重新评估 → 再次 DirectPending → 握手门 → 升回 Direct
```

改动点（仅两处，不动打洞/换面）：

1. **demote 触发源扩展**：`Direct` 态下 `ProbeResult::Unhealthy`（握手口径，现状）**或** `is_degraded == true` 连续 N=3 轮（P0 窗口语义）→ `Demote`。握手与数据面是两条独立证据链，任一连续失败即降级（AND 会让事故形态——握手抖动+数据面全丢——永远卡在 OR 的豁免里）；
2. **`degraded_reason` 生成**：demote 动作携带原因串（格式 `data-plane probe failed: loss=<pct>% via=<t>, <N> consecutive rounds`），写入 `DirectLinkStatus::degraded_reason`（新增 `#[serde(default)] Option<String>` 字段）+ `direct-switch-events.json` 的 `SWITCH_KIND_MODE_FLIP` detail + `direct-peers.json` 的 `DirectPeerView::degraded_reason`（§3.2 上报取此值）；升回 Direct 后三处置 null。

**升回的门不放宽**：demote 后走既有 `reconcile_direct` → `DirectPending` → `classify_promote_probe`（握手 ≤180s 才升）。数据面恢复但握手不新鲜 → 继续 pending，不强升——保持"promote 只认握手证据"的既有纪律（link.rs:28 的历史教训）。

### 6.2 验收对齐（todo）

| 验收 | 落点 |
|---|---|
| 两台互 ping 不通 → 矩阵 10 分钟内可见红 | 探测 30s/轮 × 3 轮降级 + 变化即报 → 理论 <2min；上限 stale 180s 兜底，远小于 10min |
| tray 显示降级原因 | §5.3 `DirectPeerView.degraded_reason` |
| 恢复后自动升回 | §6.1 握手门 + 既有 promote 链路；矩阵格子 `direct_dead → relay → direct_ok` |

---

## 7. `peer dial` 口径收紧（规格 5）

`apps/agent/src/agent/verdict.rs::dial_verdict`：

```rust
// 改前
PeerLinkState::DirectPending { .. } => (true, "direct_pending", "dial initiated, awaiting handshake"),
// 改后
PeerLinkState::DirectPending { .. } => (
    false,
    "direct_pending",
    "dial initiated, awaiting handshake — not yet established",
),
```

- **`ok` 只认 `Direct`**（数据面已验证）；`mode` 字段保留三态语义不变（`p2p_direct` / `direct_pending` / `hub_relay`），调用方仍可区分"发起成功但未建立"；
- 同步改 `DirectDialResult` 文档注释（`dial.rs:52` 现在写 "`direct_pending` (success)"）与 CLI 退出码语义：`ok=false` → 非 0 退出，打印 mode+message；
- **行为变更声明**（2026-12-31 用户拍板「按你 todo 的口径，直接执行不再算 ok」，无备选）：把"发起打洞"当成功的脚本会受影响——changelog 必记；CLI 文案明确 "已发起打洞，等待握手（未建立）"，失败行同时打印 mode（`failed: ... (direct_pending)`），避免被误读为打洞动作失败；
- **已落地**：`verdict.rs` + `apps/agent/src/agent/tests.rs`（T-A7 含 message 断言）+ `dial.rs` 字段文档 + `peer_dial.rs` 失败行输出 mode。

---

## 8. 兼容性矩阵

| 组合 | 行为 |
|---|---|
| 旧 agent → 新 hub | 不调 `/peer-probes`；矩阵该 agent 的行全缺 → `unknown`；控制台显示"未上报（旧版本）" |
| 新 agent → 旧 hub | `/peer-probes` 404 → 熔断（capability=false，server_version 变化才重试）；心跳/其余功能**零影响**（关键：不上心跳字段） |
| 新 agent → 新 hub | 全功能 |
| hub 重启 | current 在库，矩阵立即恢复（对比 `direct_links` 内存态需等下一次心跳） |
| 设备换 overlay IP | 键是 device_id，格子连续；`dst_virtual_ipv4` 展示列随下次上报刷新 |

字段级：`DirectLinkStatus.degraded_reason` / `DirectPeerView.degraded_reason` 均 `#[serde(default)]`，旧对端读到 null = "无降级信息"，不猜。

---

## 9. 测试计划（门禁：`cargo test && cargo clippy -- -D warnings && fmt`；console `tsc && oxlint && build`）

| # | 用例 | 层 |
|---|---|---|
| T-A1 | 注入 `path=direct, ok=false` 报文 → matrix API 返回 `direct_dead`；`stale_after` 过期 → `unknown` | hub 单测 |
| T-A2 | dst 离线 + 有红格 → `peer_offline` 优先于 `direct_dead`（不误染红） | hub 单测 |
| T-A3 | `ok=null` → `unknown` 而非 `direct_dead`（P0 语义穿透到 API） | hub 单测 |
| T-A4 | 同 `report_id` 重放 → 幂等不重复入 runs；`reported_at` 5min 时钟偏移排序规则 | hub 单测 |
| T-A5 | 双向不对称（A→B dead、B→A ok）→ 两个独立格子，不合并 | hub 单测 |
| T-A6 | 状态机：Direct 态连续 3 轮 `is_degraded` → Demote + reason；1 轮失败不降（去抖）；恢复 promote 后 reason 置 null | domain 单测 |
| T-A7 | `dial_verdict`：DirectPending → `ok=false`；Direct → true；Relay → false（含 message 断言） | agent 单测 |
| T-A8 | 旧 hub 404 → 熔断后不再重试；server_version 变化 → 恢复；心跳全程正常 | agent 单测 |
| T-A9 | ledger 持久化：hub 不可达排队 → 重连幂等重排；超 4096 丢最旧 | agent 单测 |
| T-A10 | 事故回归（端到端）：仿事故序列（握手抖动 + 窗口全丢）→ 3 轮内 demote、矩阵红、reason 上报、恢复后升回绿 | 集成（P0 的 T1 之上加 hub 断言） |
| T-A11 | console：`PeerMatrixBlock` 五色渲染 + tooltip 字段；`degraded_reason` 小字行 | 组件测试 |

---

## 10. 分期（依赖 P0 先行）

| 期 | 内容 | 交付物 |
|---|---|---|
| **P1a（hub 先行）** | migration 029、`POST /peer-probes` 落库（current+runs+ack+保留）、`GET .../matrix` API + 状态推导纯函数 | hub 可独立上线，旧 agent 零影响 |
| **P1b（agent 上报）** | 探测窗口 → 报文映射、节流（变化即报+60s 兜底）、本地 ledger、404 熔断 | 数据开始流入，矩阵有格 |
| **P1c（闭环）** | `on_probe` 接 `is_degraded`（连续 3 轮）、`degraded_reason` 三处传播（DirectLinkStatus / switch events / DirectPeerView） | todo 验收三条 |
| **P1d（展示+口径）** | console `PeerMatrixBlock`、设备页 reason 小字、tray 子菜单 reason、`dial_verdict` 收紧、changelog | 规格 3)5) 收口 |

顺序约束：**hub 必须先于 agent 发布**（P1a → P1b）；P1c 依赖 P0 的 `is_degraded` 修正与去抖合入；P1d 可与 P1c 并行。

---

## 11. 风险

| 风险 | 影响 | 缓解 |
|---|---|---|
| `dial_verdict` 口径变更破坏既有脚本 | 调用方把 pending 当成功 | 口径已钉死（§7）；mode 三态保留可区分；changelog + CLI 失败行含 mode 与"未建立"文案 |
| N² 行 × 60s 兜底的写放大 | 大网（>50 台）SQLite 压力 | upsert 同主键、runs 有 prune；超大网可把兜底放宽到 120s（配置项） |
| agent 时钟漂移污染新鲜度 | age 计算错、误判 stale | `age_secs` 一律用 hub `reported_at`；`probed_at` 仅展示；5min 偏移规则同 netcheck |
| `via=icmp` 的证据本身弱（ICMP 被墙 ≠ UDP 死） | 矩阵红但实际 UDP 通（假阳性） | P0 选择策略里 ICMP 旁证 + wg/tcp 兜底；`weak` 标注；`via` 随格子透出，排障先看 via；T-A10 用事故真实序列校准 |
| 降级原因字符串直传导致前后端格式耦合 | 文案改动牵连渲染 | 只做整串展示，不做解析；格式约定写在注释而非类型里 |
| 双证据链 OR 降级过于激进 | 握手抖动的健康直连被误降 | P0 demote 去抖（3 轮）+ FLIP-002 promote backoff 已有；T-A6 断言 1 轮不降 |
