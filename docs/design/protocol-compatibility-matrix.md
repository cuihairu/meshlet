# Server ↔ Agent 协议兼容矩阵（直连 A/B/C 落地后）

> 状态：2026-12-03 审核沉淀。对应改动：`EndpointKind::Underlay`、`PeerEndpoints.name`、
> `DirectEndpointReport.underlay_addrs`。机械验证见
> `crates/meshlet-domain/tests/protocol_compat.rs`（golden JSON fixture）。

## 1. 为什么需要这张矩阵

直连三方案（LAN 自发现 / 可信 underlay / 同 NAT 消抖）给 server↔agent 的 HTTP JSON
协议新增了字段和枚举值。Meshlet 是滚动升级的：server、agent、tray 可以处于不同版本，
且 agent 常跑在无人值守机器上（Windows 服务 / systemd），一次反序列化失败不会有人即刻发现。
因此需要显式记录"哪个版本的哪一端能读哪些 payload"，并用 fixture 固化 wire 字符串。

## 2. 字段与 wire 格式

| 结构 | 字段 | v1 | v2 | 反序列化策略 |
| --- | --- | --- | --- | --- |
| `PeerEndpoints` | `name` | 缺省 | `String`，默认空 | `#[serde(default)]` |
| `PeerEndpoints.endpoints[].kind` | 枚举取值 | `lan` / `public` | 增加 `underlay` | 严格枚举（未知值报错） |
| `DirectEndpointReport` | `underlay_addrs` | 缺省 | `Vec<Ipv4Addr>`，默认空 | `#[serde(default)]` |

> 类型本身没有 `deny_unknown_fields`：读到**额外未知字段**总是安全的（serde 默认忽略），
> 这是滚动升级的基础。真正有风险的是**枚举新增取值**和**必填字段缺失**。

## 3. 兼容矩阵

行 = 数据生产方，列 = 消费方。`✓` = 正常；`↓` = 直连降级（hub relay 仍可用，不中断网络）；
`✗` = 反序列化失败但该调用被 orchestrator 当 best-effort 吞掉。

| 生产方 \ 消费方 | 新 agent（v2，含 Underlay） | 旧 agent（v1，2 枚举值） |
| --- | --- | --- |
| 新 server（v2，可能下发 `underlay`） | ✓ 完整直连（A/B/C 全可用） | ↓ 该轮 `fetch_peer_endpoints` 遇 `underlay` 解析失败 → 维持 hub relay，下一轮重试 |
| 旧 server（v1，仅 `lan`/`public`，无 `name`） | ✓ 直连（A/C 可用，B 无 underlay 候选）；`name` 填空 | ✓ 完整 v1 行为 |

说明：

- **新 consumer 读旧 producer**：两个新增字段都有 `#[serde(default)]`，完全安全。
- **旧 consumer 读新 producer**：仅当新 agent 上报了 `underlay_addrs`、且 server 据此生成了
  `kind:"underlay"` 候选并下发给某个 v1 agent 时触发。v1 agent 的 2 值枚举拒绝该字符串，
  单次 endpoint 拉取失败。由于 `reconcile_direct` 把拉取失败视为"直连是增益、失败只记日志并
  保留 hub relay 全路由"，结果是**该 peer 退化为 relay，而不是断网**；下一轮重新拉，配置不改
  就一直 relay。
- **tray / console**：只读 `name`（`#[serde(default)]`）和 kind 字符串；旧值缺失/新值未知都按
  容错渲染，不影响数据面。

## 4. 升级顺序（运维约束）

要让 B 方案（可信 underlay）在混合机队中无降级：

1. **先升级所有 agent 到 v2**（含 `EndpointKind::Underlay`），再在 server 上启用 underlay
   上报/分发。此时全体 consumer 都能解析 `underlay`。
2. 若无法保证同步升级：仅在**确认没有 v1 agent 的网段**开启 `trusted_underlays`；否则 v1
   节点会持续 relay（可接受，但失去直连增益）。
3. 回滚：server 回退到 v1 后，v2 agent 因 `#[serde(default)]` 仍能正常读取，无需回退 agent。

## 5. LAN beacon 认证（Plan A）

A 方案的 UDP 广播可被同 L2 段任意主机伪造：冒充已授权 peer 的公钥 + 一个恶意 face。
为收紧该信任模型，`LanBeacon` 支持可选 HMAC-SHA256：

- 配置：`[dataplane.direct_connect] lan_discovery_psk = "<共享密钥>"`。同一 L2 段所有
  节点必须用**同一个值**；留空 = legacy 无签名模式（仅源地址校验，安全等级较低）。
- wire：`LanBeacon` 增加 `ts`（签名 Unix 秒）与 `sig`（hex HMAC）两个字段，均
  `#[serde(default)]`，覆盖 `v|ts|public_key|listen_port|sorted(addresses)`。
- 验签：接收方仅在配置了 PSK 时才强制校验 MAC + 90s 新鲜度窗口；旧的无签名
  beacon（`ts=0`/`sig=""`）在 PSK 模式下被拒（防降级攻击），无 PSK 模式下照常接受。
- 兼容：v1 旧 agent 不认识 `ts`/`sig`，因 serde 默认忽略未知字段仍可解码；v2 agent
  读 v1 旧 beacon 也因 default 填空。混合机队滚动升级不会因该字段失败。
- **配置侧警告**：`agent.toml` 的 Raw schema 带 `deny_unknown_fields`，因此**旧 agent
  二进制读到含 `lan_discovery_psk`（或 `trusted_underlays`/`lan_discovery*`）的新配置会
  启动失败**。初步启用这些新键时，必须先升级 agent 二进制再改配置——与 §4 的
  "先升 agent 再开 underlay"是同一条升级纪律，不要反序。

机械验证：`apps/agent/src/lan_discovery.rs` 的 `hmac_signature_accepts_valid_rejects_tamper_and_replay`
与 `legacy_unsigned_beacon_json_still_decodes` 等测试。

## 6. 未来改动守则

- **新增字段**：一律 `#[serde(default)]`，保证新旧双向可读。
- **新增枚举取值**：视为 breaking change；必须先确认机队消费方都已升级，或给消费方加
  `#[serde(other)]`/fallback 变体（届时同步更新本矩阵和 `unknown_kind_is_rejected_*` 测试）。
- **wire 字符串**（`kind` 的 `lan`/`public`/`underlay`）：由
  `endpoint_kind_wire_spelling_is_stable` 测试锁定，改名必须显式评审。
- **golden fixture**：`tests/fixtures/*.json` 是契约的一部分，改动需走 code review。
