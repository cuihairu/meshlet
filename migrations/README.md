# migrations

SQLx migrations 落库目录。当前版本：`026_relay_ingress_keys.sql`。

| 版本 | 内容 |
| --- | --- |
| 001_init | Phase 1 核心实体：9 表（users / networks / devices / device_keys / invitations / lan_routes / alias_mappings / config_revisions / audit_events） |
| 002_sessions | 控制台会话（`sessions`） |
| 003_agent_tokens | agent 凭证摘要 + 设备在线证据时间戳（`agent_tokens`，`devices` 增 last_handshake_at / last_report_at） |
| 004_api_tokens | 外部调用 API Token 摘要（`api_tokens`） |
| 005_recovery | 单调计数器持久化（`mesh_meta`） |
| 006_diagnostics | 诊断快照（`diagnostics_runs`） |
| 007_dataplane_evidence | 心跳回传数据面证据（`devices.dataplane_evidence`） |
| 008_device_registrations | 设备自举注册：`bootstrap_tokens`（自举码摘要）+ `device_registrations`（Pending 申请） |
| 009_deployments | `hub_deployments`（公共成功计划、恢复错误）+ `device_apply_receipts`（设备版本/哈希回执） |
| 010_segments | ADR-012 网段信任组：`segments`、`segment_grants` 与设备段归属回填 |
| 011_segment_defaults | 补齐缺失默认段并回填全部设备；默认段 ID 统一为 `seg-<network_id>` |
| 012_publish | R-06 服务发布：`publish_forwards`、`publish_http_routes`、`publish_probes`、`publish_dns_records`（四类期望配置对象）+ `publish_probe_reports`（探针健康镜像，每探针一条） |
| 013_publish_tls_passthrough | M1 更名：`publish_http_routes.tls_termination` → `tls_passthrough`（该列从来是 SNI 嗅探 + 字节直通，不做 TLS 终结；仅改列名，语义与取值不变） |
| 014_user_totp | 控制台 TOTP 二次认证：`users` 增 `totp_secret`（base32，服务端唯一持有）与 `totp_enabled`（0/1，激活后登录需第二步） |
| 015_tasks | MT-002 通用任务通道：`tasks`（id 幂等键 / 目标设备 / cmd+workdir+timeout / 状态 / retry_limit / result_ref / exit_code / log_tail / 时间戳）+ `idx_tasks_target_state` |
| 016_tasks_confirm | MT-003 用户确认交互：`tasks` 增 `confirmed_at` / `rejected_at`（用户侧确认/驳回时刻，agent 端点无确认能力）+ `parent_task_id`（重跑新代指向被驳回任务） |
| 017_device_labels | MT-005 设备标签任务路由：`devices.labels`（JSON 对象，默认 `'{}'`）+ `tasks.required_labels`（调度约束随载荷持久化，重启不丢） |
| 018_netcheck_runs | NET-DIAG-2/3 每设备网络体检判定账本：`netcheck_runs`（network_id / device_id / collected_at / overall / score / findings JSON / reported_at）+ `idx_netcheck_network`、`idx_netcheck_device`（跨设备分层故障统计的读取路径） |
| 019_netcheck_delivery | NET-DIAG 上报投递可靠性：`netcheck_runs.report_id` + `idx_netcheck_report`（network_id / device_id / report_id 唯一，重复上报幂等）+ `idx_netcheck_collected`（按收集时刻倒序的读取路径） |
| 020_netcheck_current | NET-DIAG 实时判定：`netcheck_current`（network_id / device_id 主键，每设备一条最新判定，与已确认的 journal 运行无关）+ 重建 `idx_netcheck_collected`（设备时钟超前 Hub 5 分钟以上时改用 reported_at 排序） |
| 021_network_full_tunnel | ADR-015 全流量开关：`networks.full_tunnel`（INTEGER 0/1，默认 0；存量行保持仅覆盖网/LAN 路由行为） |
| 022_account_rbac | ADR-016 账号/RBAC/注册策略：`users` 增 `instance_role`/`status`/`must_change_password`，`networks` 增 `owner_id`，新表 `network_members`、`registration_policy`（默认 `closed`）、`account_invitations`（回填最早用户为 Owner、存量网络补 Owner 成员行） |
| 023_external_identity | ADR-017 外部身份源：`identity_providers`（OIDC/LDAP + onboarding）、`external_identities`（`iss\|sub` / `entryUUID` 绑定，禁 email 自动绑定）、`group_role_mappings`（禁授 Owner）、`pending_external_logins`、`role_grants`（来源审计） |
| 024_relays | ADR-018 Relay/Connector 分离与 sticky home：`relays`、`relay_connectors`（wg_udp/quic/wss/tls_443）、`device_home_relays`（VIP 不随 relay 迁移） |
| 025_relay_agent | ADR-018 独立 relay-agent：`relay_tokens`（`mlr_` Bearer 摘要，级联随 relay 删除）、`relay_deployments`（计划哈希回执 + peer 握手年龄证据） |
| 026_relay_ingress_keys | ADR-018 §6.2 TLS-443 路径票据：`relays.ingress_hmac_key`（64-hex HMAC 密钥，启动回填存量行，仅下发本中继 `RelayPlan.transport_ingress`，不入公开视图） |

## 应用方式

```rust
// apps/server/src/store.rs
let pool = meshlet_server::store::connect("sqlite:/var/lib/meshlet/meshlet.db").await?;
```

`connect()` 在连接时执行 `sqlx::migrate!("../../migrations")`，并：
- `max_connections(1)`：SQLite 写入串行，单进程控制平面足够（ADR-002）；
- `after_connect` 里 `PRAGMA foreign_keys = ON`：SQLite 默认关闭外键，必须逐连接开启
  （migration 自身事务内的 PRAGMA 是 no-op）。

## 001_init.sql 覆盖

9 张表：`users` / `networks` / `devices` / `device_keys` / `invitations` /
`lan_routes` / `alias_mappings` / `config_revisions` / `audit_events`。

关键约束（集成测试见 `apps/server/tests/migrations.rs`）：
- `devices`：`UNIQUE(network_id, name)`、`UNIQUE(network_id, virtual_ipv4)`，
  只存 `public_key`，**无任何私钥列**（ADR-010 / §11.2）；
- `invitations`：`token_hash UNIQUE`，只存摘要，不存原始 token；
- `config_revisions`：复合主键 `(network_id, revision)`；
- 外键：`devices.network_id → networks.id` 等，孤儿设备被拒绝。

设计基线见 [docs/architecture/domain-model.md](../docs/architecture/domain-model.md)（ADR-003/009）。
