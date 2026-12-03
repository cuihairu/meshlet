# meshlet 控制台功能盘点与 Dashboard 重设计

日期：2026-12-03  
范围：`apps/server`（后端 API）+ `console`（React 管理控制台）  
结论：后端能力完整度高于控制台入口完整度；旧控制台没有真正的 Dashboard。本轮新增概览页、补齐 3 个缺失入口、重排信息架构与图标体系。

---

## 1. 产品能力全景

meshlet 是"自有 VPS + WireGuard"的自托管私人网络。控制面由 `meshlet-server`（Axum + SQLite）提供，数据面由各设备的 agent 对账执行。后端共 **64 条路径 / 82 个方法-路径组合**，统一在 `apps/server/src/lib.rs:87-220` 装配；管理端要求会话或 `read`/`write` scope 的 `mlt_` Token，写操作额外要求 CSRF 头（`auth/extract.rs:55-172`），agent 通道使用独立设备 Bearer Token。

### 1.1 按领域的能力清单

| 领域 | 能力 | 后端证据 | 控制台入口（本轮后） |
| --- | --- | --- | --- |
| 系统 | 健康检查、更新清单、Prometheus 指标 | `handlers/status.rs:6-8`、`metrics.rs:254-275` | 概览页读状态；指标仍建议外部 scrape |
| 认证 | /bootstrap 首管、登录、TOTP 二步、登出 /me | `auth/endpoints.rs:80-509` | `AuthGate`，登录二步；TOTP 管理页仍缺 |
| API Token | 签发/列表/撤销，读/写两档，只存摘要 | `api_token.rs:292-379` | **本轮新增 `/operations`** |
| 网络 | 创建、列表、`revision_id`/`apply_status` | `handlers/networks.rs`、`service/views.rs:10-23` | `/networks`，概览页 KPI |
| 设备接入 | 邀请码即时入网；自举码自助注册 → 待审批 → 批准/拒绝/撤销 | `handlers/enroll.rs:11-23`、`registrations.rs:17-181` | `/access`，概览页待审批计数 |
| 设备状态 | `online_state`（online/tunnel_only/offline）、`presence_source`、心跳证据、P2P 链路、端点 | `service/views.rs:25-75`、`presence.rs:47-60` | `/devices`、`/topology`，概览页在线数 |
| LAN 路由 | direct/alias 模式、dual_route/controlled_snat 回程、冲突检测 | `handlers/routes.rs`、`service/views.rs:231-255` | `/networks` 下钻 |
| Alias NAT | 等前缀映射，与路由同 revision 原子增删 | `alias.rs:1-171`、`service/views.rs:265-318` | `/devices` → `AliasesSection` |
| 主机转发 | 单 /32 虚拟地址，dnat_snat/dnat_only | `handlers/host_forwards.rs` | `/forwards` |
| 网段授权 | 网段 + 单向 grant（pending → applied → revoked） | `segment.rs:13-189` | `/access` → `SegmentGrantsSection` |
| 配置修订 | 单调修订、apply/rollback、hub+设备回执+业务连通性收敛 | `revision.rs:55-147`、`convergence.rs:19-40` | `/networks` 下钻，概览页快捷 Apply |
| 服务发布 | L4 端口 / HTTP 路由 / 健康探针 / 内部 DNS + agent 回报 | `publish/routes.rs:15-51`、`publish/views.rs` | **本轮独立为 `/publish`**（原挂诊断页） |
| 任务 | 派发 → ack → running → done/failed，用户确认/驳回重跑，标签路由 | `task/routes.rs:36-157`、`task/models.rs` | `/devices` → `TasksSection` |
| 诊断 | 13 项检查，分层 control_plane/tunnel/routing/forwarding/alias | `diagnostics.rs:145-190` | `/diagnostics`，概览页失败项前置 |
| 拓扑/P2P | 直连候选、迟滞状态机、RTT/丢包/流量 | `p2p/` 领域模块、`TopologyDiagram.tsx` | `/topology`，概览页直连覆盖 |
| 审计 | 受控字段事件、分页 | `audit.rs:114-148` | **本轮新增 `/audit`** |
| 备份/恢复 | HTTP 本地一致性快照；恢复为离线 CLI | `backup.rs:1-124`、`main.rs:252-286` | **本轮新增 `/operations` 的备份区** |
| Agent 通道 | 心跳、期望计划、直连端点、应用回执、任务拉取/结果 | `agent.rs:232-589` | 无直接页面（由上述读视图间接呈现） |
| SSH 分发 | 服务端下发计划段，agent 写 `ssh-sync.json` | `apps/agent/src/ssh_sync.rs` | 无页面（由 agent 配置驱动） |

### 1.2 已实现但且已补上入口的能力

本轮之前，后端已实现但控制台完全没有操作入口的有：**审计、备份、API Token**（另有 2FA 管理、设备标签编辑、发布授权检查仍未做页面）。本轮把前三项接入 `/audit` 与 `/operations`，并在 `api/index.ts` 增加 `listAudit` / `createBackup` / `listApiTokens` / `createApiToken` / `revokeApiToken`。

---

## 2. 旧控制台的问题诊断

证据均来自改造前源码：

1. **没有 Dashboard**。根路由直接重定向到网络 CRUD 列表（`App.tsx:118` `<Navigate to="/networks" />`）；全库无 `Statistic`/`Card`/`Progress` 引用，无聚合端点。用户进入系统看不到"整体是否健康、几台离线、几台待审批、哪个修订失败"。
2. **关键状态埋在表格单元格里**。设备在线状态只是设备表的一个 Tag（`DevicesSection.tsx:82-95`）；修订收敛把 hub 状态、设备回执、等待 ID、每设备错误、hub 恢复错误、连通性 6 类信息塞进单个单元格（`RevisionsSection.tsx:99-142`）。
3. **IA 按后端对象切分且互相矛盾**。`/forwards` 整页只有一张表；"服务发布"被塞进 `/diagnostics`（`DiagnosticsPage.tsx:21`）；`/networks` 同时承担网络列表、LAN 路由、修订三件事；侧栏 6 项平铺无分组，注释仍写 "four functional domains"（`App.tsx:81-83`）。
4. **高频操作深埋三层**。Apply/Rollback 要"网络 → Open → 修订表 → 最后一列"；审批藏在注册表格行内；诊断入口在 `<h2>` 里。
5. **网络作用域不在 URL**，存 `localStorage` 且自动选第一个网络（`network-provider.tsx:28-39`），无法深链、难以感知当前作用域。
6. **刷新机制失效**：`refresh()` 实际只重载网络列表，但被设备、注册、任务、发布等区块当作 `onChanged` 使用（`DevicesPage.tsx:18-20` 等），同页其它区块不会更新；`refreshKey` prop 是死代码。
7. **缺 404 兜底**：未知 hash 渲染空白容器（`App.tsx:117-125`）。
8. **图标与品牌缺失**：侧栏纯文字无图标；favicon 是紫色模板闪电，与 meshlet 品牌（绿）无关。

---

## 3. 新信息架构

```
总览 (Overview)
├── /dashboard          全局健康度、KPI、待处理队列、快捷入口
监控 (Monitor)
├── /topology           P2P 拓扑、直连/中继路径
└── /diagnostics        13 项检查、设备上报快照
设备与接入 (Devices & access)
├── /devices            设备状态、Alias、任务队列
└── /access             待审批、邀请、自举码、网段授权
网络与服务 (Network & services)
├── /networks           网络、LAN 路由、配置修订
├── /forwards           主机转发
└── /publish            L4 / HTTP / DNS / 探针（本轮从诊断页拆出）
运维 (Operations)
├── /audit              审计事件分页
└── /operations         备份 + API Token
```

### 3.1 Dashboard 的信息层级

1. **健康横幅**：`healthy / warning / critical` 三档，由可解释的证据推导（失败修订或失败探针/任务/检查 = critical；待审批、离线设备、未收敛修订、不可用检查 = warning）。`tunnel_only` 明确不算在线。
2. **6 张 KPI 卡**：在线设备、待审批、配置修订、直连覆盖、检查通过、健康探针；每张卡可点击进入对应域。
3. **待处理队列**：把散落在各页的失败/待办前置，按严重度分层，提供 Apply / Run checks 就地操作。无事项时显示明确空态。
4. **当前网络快照**：网络数、修订号、hub apply 状态、上次检查时间；设备状态与检查结果两条分布条。
5. **快捷入口**：六个域的一跳入口。

数据完全由现有 list 端点在前端聚合，不引入后端改动；15 秒自动刷新，仅作用于概览页。`diagnostics` 404 被解释为"未运行"而非错误。

### 3.2 图标体系

- 导航按语义配 antd 图标：Dashboard / Apartment / Experiment / Desktop / Team / Cluster / Swap / Rocket / FileSearch / Tool。
- 品牌标识改为统一的「六边形汇聚」标记（保留六边形轮廓，三条链路汇入中心节点），同时用于顶栏、登录页与 favicon；颜色沿用 `tokens.ts` 的 accent，深浅主题自适应。
- 健康度同时用颜色与文字编码，不依赖单一色彩通道。

---

## 4. 本轮改动文件

**新增**

- `console/src/pages/dashboard/DashboardPage.tsx` — 概览页
- `console/src/pages/dashboard/dashboard-utils.ts` — 纯聚合与健康度推导
- `console/src/pages/publish/PublishPage.tsx` — 发布独立路由（复用原 Section，避免破坏测试）
- `console/src/pages/audit/AuditPage.tsx` — 审计日志
- `console/src/pages/operations/OperationsPage.tsx` — 备份与 Token
- `console/src/dashboard.test.tsx` — 8 个聚合单测

**修改**

- `console/src/App.tsx` — 分组导航、图标、新路由、404、BrandMark
- `console/src/App.css` — 导航分组、Dashboard、运维页、响应式样式
- `console/src/api/index.ts` — 5 个运维 API 方法与类型
- `console/src/i18n/en.ts`、`zh.ts` — 新增文案（类型约束保证双语齐备）
- `console/src/pages/diagnostics/DiagnosticsPage.tsx` — 移除发布区块
- `console/public/favicon.svg` — 紫色模板闪电 → 六边形汇聚标识

**保持不变**：测试依赖的 class name（`.panel`、`.sidenav a`、`.cell-ellipsis`、`.state-offline`、`.direct-peer` 等）与 focus ring 约定；原有 39 个测试全部通过。

**后续生产页面视觉对齐（同日）**

- 新增共享 `console/src/components/PageHeader.tsx`：统一标题、副标题与右侧操作区，仍是 `.panel` 的直接子元素，`.panel > h1` 视觉契约通过 `.panel > .page-head h1` 延续。
- 9 个旧页面（网络、诊断、设备、准入、转发、拓扑、发布、审计、运维）全部接入统一页头，补双语副标题；网络/设备/准入/转发/拓扑/发布页头加入刷新入口。
- `App.css` 增加页头布局、表头大写小字、antd Tag 胶囊化与移动端适配；Section 卡片化规则排除 `.page-head`，避免双重边框。
- `i18n` 新增 9 组 `page.subtitle.*`，en/zh 同步；未修改任何被测试断言的英文原值。
- 所有表格、表单、SVG 拓扑与 load-bearing class（含 `.direct-candidates`、`line.topo-link-direct/relay`）保持原样。

**组件级像素对齐（同日，保留 antd）**

- 新增 `console/src/preview-parity.css`，把 `docs/design/dashboard-preview.html` 的尺寸逐项移植到真实 antd DOM：外壳 1500px 居中、顶栏 `-24px/24px`、页头 1.5rem 且无下边框、卡片 20px padding / 8px radius、Button `7px 14px` / 6px radius、Table `0.8125rem` 正文 + `0.72rem` 大写表头 + `10px 12px` 单元格、Tag 999px 胶囊与状态底色、Input/Select 1px 边框与 `7px 11px` padding、Tabs 下划线对齐预览。
- 不替换任何 antd 组件：Table / Form / Select / Input / Button / Tag / Tabs 全部保留，只做 CSS 重定义；`focus-visible` 规则与测试依赖 class 未动。
- 结构层用 `.cols` / `.split` / `.stack` 栅格包装：诊断页主检查 + 侧栏直连/快照，网络详情路由 + 修订，设备页三段堆叠，运维页备份 + Token 双栏；包装层透明，不产生嵌套卡片。
- 准入页改用 antd `Tabs` 组织四个域（待审批 / 邀请 / 自举码 / 网段授权），每个页签内仍是原来的 antd Table/Form。
- `PageHeader` 增加可选 `code` 参数，页头副标题按预览格式显示 `· <code>overlay_cidr</code>`；7 个网络作用域页面已接入。

---

## 5. 验证

- `pnpm exec tsc -b`：通过
- `pnpm exec vitest run`：**10 files / 47 tests 全绿**（改造前 39，新增 8）
- `pnpm run build`：通过（3159 modules；存在既有的单 chunk >500kB 提示，未在本轮处理）
- 像素对齐后复检：`tsc -b` 通过、`vitest run` 10 files / 47 tests 全绿、构建产物含 parity 选择器。

---

## 6. 建议的后续项（本轮未做）

1. **网络作用域 URL 化**：把 `selectedId` 放进 hash 路由（如 `/dashboard?network=xxx`），支持深链与多网络对比；同时修掉 `refresh()` 语义与 `refreshKey` 死代码，改为统一失效机制。
2. **补齐状态联合类型**：`status`/`online_state`/`apply_status` 目前是裸 `string`，`status-tag.ts` 用硬编码 Set 映射；服务端新增状态会静默降级为灰色，健康度聚合应先与后端枚举对齐。
3. **仍无入口的后端能力**：2FA 状态/启用/停用、设备标签编辑、发布授权检查、资源详情 GET、SSH 分发配置。
4. **发布页首屏**：探针 `last_state` 应成为发布页的一等状态列，而不是埋在表格里。
5. **拓扑可扩展性**：固定 `1000×620` 坐标、无缩放/下钻，节点增多会重叠。
6. **构建体积**：单 chunk 1.1MB，可按路由做 `React.lazy` 拆包。
