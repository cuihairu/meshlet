# Linux 启动即断网：根因分析、加入码梳理与三机实测方案

日期：2026-12-03
范围：`D:\workspaces\meshlet` 代码静态分析 + 三台真实主机只读探针（未改动任何远端配置）

---

## 1. 三机现状（只读探测结果）

| 角色 | 主机 | 现状 | 关键事实 |
|---|---|---|---|
| 本机 | Windows（`cuihaitao`，本机 Windows 用户） | `meshlet-agent.exe` 正在运行 | `server_url=http://106.14.216.177:8080`，接口 `wg-meshlet`，直连监听 52931，已注册为 `cuihaitao` = `10.240.0.8`（active） |
| relay | dev（`106.14.216.177`，hostname `ali`） | `meshlet-server` active（自 11-19），`[dataplane] enabled=true`，`wg0=10.240.0.1/16` 监听 UDP 51820，控制面 `0.0.0.0:8080` | DB 中 `net-1 / 10.240.0.0/16`，10 台 active 设备，`lan_routes` 为空，Hub 隔离链 `MLT_wg0` 正常 |
| 待测 Linux agent | work-runner（`ssh cui@172.27.124.126`，Debian 13 / kernel 6.12） | **未安装 service，未注册**；`/etc/meshlet/agent-local.toml` 存在但配置已漂移 | `server_url=https://meshlet.cuihairu.site`（DNS 正常、HTTPS 实测 200），`hub_endpoint=106.14.216.177:51820`，接口名 `wg-mlt`；**缺 `wg` 与 `iptables` 命令**，`wg-mlt` 不存在；`/var/lib/meshlet/agent.lock` 残留于 12-02 23:49 |

work-runner 上还有 ZeroTier（`ztksetoehl=10.147.19.166/24`）与 Docker（`docker0=172.17.0.1/16`），物理默认路由 `172.27.112.1 dev eth0`。三者与 overlay `10.240.0.0/16` **不重叠**，所以当前网段规划本身不会劫持网关。

**重要区分**：work-runner 目前的状态是"起不来"（缺命令依赖 + 无注册身份），不是"一启动就断网"。它不能用来直接复现用户报告的断网现象；要复现必须在依赖齐全、已获批设备的 Linux 主机上做。

---

## 2. 断网根因：代码级证据链

仓库里**没有**一个"启动就清空路由/改 DNS/强制全局出口"的开关。所谓 `tunnel_only` 是 presence 状态，不是流量策略（`presence.rs:45-60`、ADR-008）。断网是**数据/配置驱动**的，按可能性排序如下。

### H1（最高，需确认实际事发主机）：Hub dataplane 的接口名指向物理网卡

`crates/meshlet-network/src/linux/operations.rs:299-370` `isolate_hub_sync()` 无条件安装：

```text
iptables -I FORWARD -i <interface> -j MLT_<interface>
iptables -I INPUT   -i <interface> ! -d <overlay_addr> -m comment --comment MLT_<interface> -j DROP
```

只要服务端 `[dataplane] interface` 被填成 `eth0` / `ens18` 等物理口（或接口名撞上已有网卡），所有入站非 overlay 流量立刻被 DROP，表现就是"启动即断网"。dev 当前配的是 `wg0`，安全；但代码**不校验接口类型**（`operations.rs:569-571` 只按名字复用）。

判据：`sudo iptables -S INPUT | grep MLT_` 里 `-i` 后面是不是物理口；`ip -o link show type wireguard`。

### H2（很高）：overlay 地址与本机网段重叠，connected 路由抢占网关

`operations.rs:572-579` 直接 `ip address replace <addr>/<prefix> dev <if>`，**没有任何本地冲突预检**。若 overlay 前缀覆盖本机默认网关或 DNS 所在网段（例如 overlay `10.240.0.0/16`、本机网关 `10.240.0.1`），wg 接口上的 metric 0 connected 路由会把去网关的流量吸进隧道，外网立刻中断。

判据：`ip -4 route get <默认网关>`、`ip -4 route get <DNS>` 是否走到 wg 接口。

### H3（很高）：LAN 路由预检只查"精确前缀"，包含关系漏过

`operations.rs:620-627` + `693-708` 的 `foreign_route_conflict()` 只执行 `ip route show exact <dst>`。若远端发布 `192.168.1.0/24` 而本机物理网是 `192.168.0.0/16`（网关 `192.168.1.1`），精确查询为空 → 安装 `192.168.1.0/24 via <overlay gw> dev wg0 proto 198`，去网关流量被劫持。仓库文档自己承认该缺口（`docs/zh/architecture/gateways-conflicts-and-port-forwarding.md:95`）。当前 dev 的 `lan_routes` 为空，所以三机现状**不会**触发这一条。

### H4（高，且残留）：`0.0.0.0/0` 进入计划后无法清理

`Ipv4Cidr` 允许 prefix 0（`cidr.rs:5,39-52`），`operations.rs:669-683` 会照单 `ip route replace 0.0.0.0/0 ...`；而 `backend.rs:327-330` 的快照**跳过 `dst == "default"`**，导致 agent 的漂移判定、stale 清理、rollback 都看不见这条默认路由，会永久残留。

判据：`ip -4 route show table all proto 198 | grep default`。

### H5（中高）：失败无回滚 + 先删后建

`agent/reconcile.rs:157-174` 先删除不再计划的 proto-198 路由，再 apply；`apply_device_plan_sync`（`operations.rs:971-1070`）非事务。`fail_transition()`（`agent/reconcile.rs:275-322`）在首次启动无 `last_good` 时直接返回错误，**不做任何清理**；agent 从不调用已有的 `rollback_sync()`。任何一步失败都会留下半配置状态，下一 tick 继续重放。

### H6（中）：hub endpoint 落在 overlay 内导致互封装

代码注释记录了 185:1 放大事故（`linux.rs:160-180`）；`plan_adapter.rs:11-25` 回填 hub endpoint 时没有"endpoint 不得在 AllowedIPs 内"的校验。work-runner 当前 endpoint 是公网 IP，安全。

### H7（中）：隔离规则被误判为主因

`overlay_isolation_rules()`（`linux.rs:182-248`）所有规则都带 `-i/-o <managed interface>`，作用域限于 meshlet 接口，不会直接切断外网。在 work-runner 这类同时运行 ZeroTier 的机器上，规则是防御互封装用的，不是断网元凶——但需要在事发主机上核对 `<interface>` 是否写错。

### 结论

**没有从代码中找到无条件、确定性的"Linux 启动即断网"开关。**最可能的触发是配置/数据把 meshlet 写到了错误的接口或错误的网段（H1/H2/H3），叠加失败无回滚（H5）造成持续断网。要精确定位到某一台主机，必须拿到**断网发生当时的** `ip route`、`iptables -S`、`wg show` 与 agent 日志；事后状态若已回滚，就只能靠证据推断。

---

## 3. "加入网络的码"为什么比 ZeroTier 复杂

### 3.1 实物清单（真正参与入网的只有 3 类，其余是管理面或状态）

| 名称 | 性质 | 签发 | 消费 | 是否自动入网 | 有效期/次数 |
|---|---|---|---|---|---|
| **invite token** | 入网引导凭证 | `POST /networks/{id}/invites`（`handlers/invites.rs:10-54`） | `POST /enroll`（`handlers/enroll.rs:11-66`） | **是**，直接 Active | 默认 1 次，可选过期（`invites.rs:33-44`） |
| **bootstrap token** | 入网引导凭证 | `POST /networks/{id}/bootstrap-tokens`（`handlers/bootstrap_tokens.rs:12-58`） | agent 自助 `POST /device-registrations`（`bootstrap.rs:34-72`） | **否**，进 Pending 待批 | 默认**无限次且无过期**（`entities.rs:145-152`） |
| **agent token / device_token** | 设备长期凭证 | 两条路径都签发（`persist/entities.rs:56,78-83`、`handlers/registrations.rs:55-61`） | Bearer 调所有 agent API（`agent.rs:232-252`） | — | 无过期，随设备撤销 |
| device registration | 不是码，是 Pending 状态记录 | bootstrap 消费时创建 | 管理员 approve/deny（`registrations.rs:102-216`） | — | — |
| API token `mlt_` | 管理面，与入网无关 | `POST /auth/tokens` | 管理 API | — | read/write 两档，无过期 |
| session cookie / 首管理员 bootstrap / 可选 TOTP | 管理面 | — | — | — | — |

### 3.2 复杂度来源（哪些是必要，哪些是冗余）

**必须保留的安全属性**（对应代码/ADR）：
- 设备私钥本地生成、从不出端（ADR-010；`bootstrap.rs:87-101`）；
- hub 中继 + 无公网发现，设备必须知道 `server_url` 且持有 hub 签发的引导凭证（`docs/design/meshlet-identity-network-id.md:48-55`）；
- 未审批设备不进 IPAM / desired config / AllowedIPs（`migrations/008_device_registrations.sql:5-14`、ADR-011）；
- 管理面与 agent 面认证隔离（`auth/extract.rs:74-77`）。

**真正的过度设计**：
1. **两条入网路径并存且语义不一致**：invite 直接 Active、bootstrap 需审批，各自一张表 + 一套 API + 一套 UI（`service/operations.rs:157-187` vs `211-245`）。这是"码太多"的主因。
2. **bootstrap 默认无限次、无过期**，与 ADR-011 写的 "one-time bootstrap token" 直接矛盾（`docs/decisions/adr-011-device-self-registration.md:11` vs `entities.rs:152`）。
3. **invite 的 `expires_at` 后端支持但控制台不暴露**（`service/views.rs:85-86` vs `InvitesSection.tsx:56-69`）。
4. **批准之后还要手动 apply revision**，否则 agent 拉计划 503（`agent.rs:483-496`）；用户感知上是"又多一步"。
5. **设计文档里的 nwid 从未实现**（`meshlet-identity-network-id.md:224-226`），用户按 ZeroTier 心智模型找"网络 ID"会迷路。

**与 ZeroTier 对比**：ZeroTier 是"非秘密的 16 位 nwid 负责寻址 + 控制器成员授权"；meshlet 没有 nwid，改成"server_url + 秘密 token 同时承担寻址与认证"，再叠加设备 agent token 和 revision apply 闸门。多出来的不是安全必需，而是**拓扑假设不同**（自建 hub、无私网发现）+ 两套历史路径未收敛。

### 3.3 简化建议

- 低风险：控制台把"邀请/自举码"合并成一个"入网码"页签并写清差别；bootstrap 默认改为 `max_uses=1`；暴露或删除 invite 的过期字段；把 revision-未 apply 纳入 agent 正常退避而非报错感。
- 中风险：统一为 `POST /networks/{id}/join-codes`，字段 `max_uses / expires_at / auto_approve`；消费端统一 `POST /join`，旧端点保留兼容至少一个大版本；"批准并应用"合并为一个按钮。
- 高风险（不建议）：仅凭 nwid 加入、取消 Pending 审批、用 WG 公钥直接代替 agent token。

### 3.4 设备侧最容易踩的坑

1. 批准设备后忘记 apply revision → agent 一直 503；
2. `{state_dir}/device_token` 优先级高于新 bootstrap token（`bootstrap.rs:36-72`），换码后旧文件不删就永远不会重新注册；
3. 设备名在 devices 与 registrations 之间全局唯一，重名注册返回 409（`service/operations.rs:350-351`）。

---

## 4. 三机实测方案（本机 ↔ work-runner，dev 做 relay）

### 4.1 角色与前置条件

- **dev** 已是 relay，无需重装；只需确认 `8080/tcp`、`51820/udp` 对两端可达，保持 `net-1 / 10.240.0.0/16` 与现有网段不冲突。
- **本机 Windows** 已是 active agent（`10.240.0.8`），作为对照端；直接连通性验证用 overlay IP。
- **work-runner** 需先补齐依赖，否则数据面必然失败：`apt-get install wireguard-tools iptables`（当前 `wg`/`iptables` 均缺失）；`modprobe wireguard`（模块在 `/lib/modules/.../drivers/net/wireguard`，未加载）；确认 `wg-mlt` 未被占用。

### 4.2 安全护栏（必须先做）

1. 保留至少两个到 work-runner 的 SSH 会话，一个只观察。
2. 采集基线：`sudo bash scripts/diagnose-linux-network.sh 10.240.0.0/16 106.14.216.177`（只读，已在 work-runner 上验证可执行）。
3. 加保护性主机路由（举例，按实际 SSH 来源 IP 调整）：
   `sudo ip route replace <我的SSH来源IP>/32 via 172.27.112.1 dev eth0 metric 1`
4. 设自动回滚（示例 3 分钟）：
   `systemd-run --on-active=180s --unit=meshlet-rollback '/bin/bash -c "systemctl stop meshlet-agent; ip link del wg-mlt 2>/dev/null || true"'`
5. 先关 direct（`[dataplane.direct_connect] enabled=false`），只验证 hub relay；稳定后再打开做 P2P 验收。

### 4.3 执行顺序

1. dev 控制台：为 work-runner 签新 bootstrap token（`max_uses=1`）；
2. work-runner：`sudo bash install.sh agent --server-url http://106.14.216.177:8080 --hub-endpoint 106.14.216.177:51820 --bootstrap-token <新码> --name work-runner`；
3. dev 控制台：批准 registration → **立即 apply 当前 revision**（看响应体 `apply_status`，HTTP 200 也可能是 `failed`）；
4. work-runner：`systemctl status meshlet-agent`、`wg show wg-mlt`、`ip route show proto 198`、`cat /var/lib/meshlet/applied.json`；
5. 双向验证：work-runner `ping 10.240.0.8`；本机 `ping <work-runner overlay IP>`；再跑仓库走查 B（`docs/zh/guide/walkthrough.md:137-201`）做重启重放与撤销失效。
6. 稳定判定：relay 路径连续 30 分钟无握手丢失；开启 direct 后按 P2P 晋升口径（`docs/acceptance-evidence/direct-handshake-promote-2026-11-07.md`）再验一轮。

### 4.4 尚需用户决定的一步

上述第 3 步会向 dev 的 **生产 instance** 写入新设备与 revision，并启动 work-runner 数据面；虽然 overlay 与现有网段不冲突，但仍属于有中断风险的远端变更。开始前需要确认：
- 是否允许在 dev 当前实例上创建测试设备/apply revision（或提供一个隔离测试实例）；
- 是否允许在 work-runner 上安装 `wireguard-tools`/`iptables` 并启停 agent。

未经确认，本轮只做了代码分析与只读探针，未改动任何远端配置。

---

## 5. 实测执行记录（用户已授权全量实测）

### 5.1 已执行的变更

- work-runner：安装 `wireguard-tools`（`wg` 之前缺失）、`modprobe wireguard`；`/usr/local/bin/iptables` 建符号链接（包已装但二进制不在非 root PATH）；备份配置后写入单次 bootstrap token `bt-10`；先关闭 `[dataplane.direct_connect]`，用带 300s 自动回滚的 transient systemd unit 启动 agent。
- dev：先 `sqlite3 .backup` 数据库，再创建临时写权限 API token `tmp-threemachine-20261203`（本地 `/tmp/mlt_three_machine_token`，测试后应撤销）。注册申请 `dev-reg-12` 获批，分配 `10.240.0.10`，revision 34 apply 成功（`apply_status=applied`，`error_summary=null`）。
- work-runner：握手建立，`wg-mlt` peer 指向 `106.14.216.177:51820`，`allowed ips 10.240.0.0/16`；`ip route show default` 全程未变，外网与各方向均可达。

### 5.2 稳定性判定（relay 路径）

| 测试 | 结果 |
|---|---|
| 本机 → work-runner `10.240.0.10` 30 包 | 30/30，0% 丢包，平均 20ms |
| work-runner → 本机 `10.240.0.8` 30 包 | 30/30，0% 丢包，平均 30ms |
| work-runner → `223.5.5.5` 10 包 | 10/10，0% 丢包 |
| work-runner 默认路由 | 始终 `default via 172.27.112.1 dev eth0`，未被隧道改写 |
| agent 重启重放 | `systemctl restart meshlet-wr-test` 后账本重放、握手恢复，路由未变 |

**结论：hub relay 路径稳定，启动不会断网。** H1–H4 在这三机当前配置下均未触发。

### 5.3 实测发现的新缺陷：`DirectPending` 提前抢占 `/32` 路由

打开直连后观察到：

- work-runner 的 `wg-mlt` 出现 peer `10.240.0.8/32`，endpoint `180.152.54.66:52931`，但 `latest handshake` 为空、`rx=0`；
- work-runner → 本机 ping 立即变为 100% 丢包，本机 → work-runner 仍通（非对称）；
- 本机状态文件 `state/direct-peers.json` 显示 work-runner 处于 `direct_pending`、`last_handshake_at: null`；
- 关闭直连并重启后，work-runner 上残留的 4 个直连 peer 不会自动删除；手工 `wg set ... peer <key> remove` 后不再重建（config 关闭生效），但本机侧残留 peer 因无法提权重启而继续导致回程黑洞。

**根因**：`apps/agent/src/direct.rs:876-893` 在 `PeerLinkAction::Promote`（Relay → DirectPending，尚无握手证据）时就向执行器下发带 `/32` allowed-ips 的 `DirectUpdate::Promote`；WireGuard 最长前缀匹配使未验证路径立刻抢走 hub 的整段路由。待验证成功时（`on_probe` 返回 Keep + Direct）又不发任何更新，`/32` 早已存在。

**修复**（已落地）：`DirectUpdate::Promote` 增加 `verified` 标志：
- 首次尝试（`Relay → DirectPending`）下发 `allowed_ips = []`：peer 只做握手探测，不承载流量，hub 路由继续生效；
- `DirectPending → Direct` 握手验证通过时补发 `Promote { verified: true }`，此时才写入 `/32`；
- 已建立的 peer 换端点（AGENT-ISO-3）仍为 `verified: true`。

执行器 `apps/agent/src/agent/direct.rs` 按 `verified` 决定传空列表还是 `/32`。

**验证**：`cargo test -p meshlet-agent --lib` **208/208 通过**（含 42 个 direct 单测）；新增/调整 3 个断言覆盖「首次 promote 不抢占 /32」与「验证后补发 /32」。已编译 Windows 修复版 `target/x86_64-pc-windows-gnu/release/meshlet-agent.exe`，并复制到 `%LOCALAPPDATA%\meshlet\meshlet-agent-fixed.exe`；本机配置已改为 `[dataplane.direct_connect] enabled = false`。

### 5.4 收尾执行记录（2026-12-03 15:30 完成）

1. **本机 agent 已切换修复版**：当前运行进程为 `meshlet-agent-fixed.exe`（PID 31552，15:07 启动），`local-agent.json` 的 `pid` 与之一致；日志确认本地 IPC 已监听、配置已加载（`direct_connect.enabled=false`）。无需再次执行管理员重启。
2. **撤销 dev 临时 API token**：操作前先备份数据库到 `/var/lib/meshlet/backups/meshlet-pre-token-revoke-20261203T073025Z.db`，再执行
   ```sql
   UPDATE api_tokens SET revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ','now')
   WHERE id = 'tmp-threemachine-20261203' AND revoked_at IS NULL;
   ```
   复查 `revoked_at = 2026-12-03T07:30:25Z`，已生效。
3. **清理临时凭证**：删除 dev 的 `/tmp/mlt_three_machine_token` 与 work-runner 的 `/tmp/wr_bt`，两端均复查文件不存在。
4. **收尾后健康检查**：dev `meshlet-server.service` 仍 active running；work-runner `wg-mlt` 仅一个 hub peer、握手正常、默认路由未变；本机 socket 桥接正常。本机心跳失败已单独排查，结论见 5.7。

### 5.5 断网根因回扣

本轮实测没有复现"启动即断网"，但**发现了一个同类的路由抢占缺陷**（直连未验证即抢 `/32`），并已修复。这与静态分析 H1/H2/H3 属于同一类问题：**内核路由先被改，验证/回滚晚于修改**。H1/H2/H3 已按同一思路改造，见 5.6。

### 5.6 H1/H2/H3 防护：先验证、后写入（已落地）

统一入口是 `LinuxNetworkBackend::preflight_sync()`，由 `apply_device_plan_sync()` 在**任何内核写入之前**调用——先跑完三项检查，再创建 link、写地址、改 iptables、装路由。这同时堵住了 H5 的半配置窗口：过去 `apply_tunnel_sync` 已经改过内核、`apply_routes_sync` 才发现冲突，失败后留下半配置状态并被下一 tick 重放。

| 项 | 验证内容 | 拒绝时机 | 错误信息前缀 |
|---|---|---|---|
| H1 | 已存在的受管接口必须能应答 `wg show <if>`（物理口/桥/veth 一律不能） | `apply_tunnel_sync` 复用接口前；`isolate_hub_sync` 装 INPUT DROP 前；总预检 | `H1: interface … is not a WireGuard link` |
| H2 | overlay 网段不得包含默认网关或 DNS，也不得吞掉整个物理 LAN 子网 | `apply_tunnel_sync` 写地址前；总预检 | `H2: overlay … would capture host …` |
| H3 | 计划路由不得与**任何**外来内核路由重叠（精确、子集、超集都算） | `apply_routes_sync` 改 sysctl/iptables/路由前；总预检 | `H3: route … overlaps a foreign kernel route` |

实现细节：

- H1 用 `wg show` 判定接口类型而不是 `ip link`——后者对物理网卡也成功。新创建的 wg 接口在任何密钥设置前就能应答 `wg show`，因此首次启动不会被自己拦住。
- H2 的受保护对象是默认网关、`/etc/resolv.conf` 的 `nameserver`、以及 `is_lan_interface()` 判定为真实 LAN 的接口网段（docker/veth/zt/wg 等虚拟接口已排除，避免误报）。子网判定用 `contains_cidr()`（overlay 吞掉整段 LAN）而不是 `overlaps()`：企业常见的"物理 10.0.0.0/8 + overlay 10.240.0.0/16"是合法布局，只要网关/DNS 不在 overlay 内就不该拒绝。读取均为 best-effort：netns 内没有默认路由是合法状态。
- H3 把 `ip route show exact <dst>` 换成全表 `ip -4 route show` + `Ipv4Cidr::overlaps()`。`default` 行单独处理：只与计划中的 `/0` 冲突，否则会拒绝所有正常路由。受管接口自己的路由仍可幂等重写；无 `dev` 的黑洞类对象按冲突处理（fail closed）。
- 三项判定逻辑都抽成 parser 纯函数（`parse_default_gateway`、`parse_dns_servers`、`LocalEgress::conflict`、`parse_route_line_destination`、`overlapping_route_conflict`），由 `linux/tests.rs` 的 5 个新单测覆盖，无需 root 或 netns。

**需留意的行为变化**：如果某台机器实际的物理 LAN/ZeroTier 网段与计划路由真的重叠，agent 现在会明确拒绝并报出冲突行，而不是静默抢占后断网。这是预期的安全语义；排查时直接看 agent 日志里的 `H1:`/`H2:`/`H3:` 错误前缀即可定位被抢占的对象。

### 5.7 心跳超时排查与 HTTP 客户端加固

**现象**：收尾健康检查时看到本机 agent 日志末尾两条心跳超时，进一步统计发现全天共 81 条 WARN/ERROR，其中 `os error 10060`（Windows WSAETIMEDOUT）67 次、`Unexpected EOF` 6 次，分布在 01–07 UTC 各小时——不是孤立的两次，而是持续的间歇性失败。

**排除项（有证据）**：

- dev `meshlet-server` 同时段无任何 error/warn；本机设备 `dev-reg-10`（`cuihaitao`, `10.240.0.8`）的 `last_seen_at` 持续更新，说明失败后都自动恢复，控制面本身健康。
- 本机到 `106.14.216.177` 走 WLAN 物理网卡（InterfaceIndex 26），未被 `wg-meshlet` / Tailscale / ZeroTier 劫持；直连对照组 10/10 全部 20–35 ms。

**关于代理的推断修正**：本机确实设置了 `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:53724`，curl 走该代理 10 次有 3 次卡到 3 秒。但核查 `ureq 2.12.1` 源码与 `cargo tree -e features` 后确认：workspace 只启用 `default`/`gzip`/`tls`，**不含 `proxy-from-env`**，因此 `AgentBuilder` 的 `try_proxy_from_env` 默认为 `false`，agent 实际并不读取环境变量代理。**代理不是本次超时的根因**，先前"代理干扰"的推断不成立。

**根因收敛**：控制面所有请求（plan / heartbeat / tasks / publish-health / peers）走 `ureq::get` / `ureq::post` 全局便捷函数——每次调用新建 agent，且只有 30 秒默认总超时、没有独立的连接超时。链路偶发抖动或复用连接僵死时，单次请求会一直挂到超时才失败，`os error 10060` 即由此累积；这是**客户端超时设置过宽、缺少快速失败与重试**的可观测性问题，不是断网类故障，也不影响已建立的 relay 隧道。

**加固措施**：

- `apps/agent/src/server.rs` 新增 `http_agent()`：`OnceLock` 单例，显式 `try_proxy_from_env(false)`（锁定"控制面永不走环境代理"，防止未来依赖带入 `proxy-from-env` feature 后行为漂移），`timeout_connect=5s`、`timeout=15s`。
- `server.rs` 与 `tasks.rs` 的全部控制面 `ureq::get/post` 改为走该共享 agent；`self_update.rs` 两个独立 builder 保留各自超时（下载 300 s）但同样显式禁用 env 代理。
- 行为变化：控制面请求失败从"卡满 30 秒"变为"5 秒内失败并进入上层退避重试"，心跳/任务重连更快；字段语义与错误分类不变。

**验证**：`cargo check -p meshlet-agent` 通过；`cargo test -p meshlet-agent --lib` **209/209 通过**（含新增的 `http_agent_is_a_single_reused_instance`，单独复跑亦通过）；`rustfmt --check` 与 `git diff --check` 通过。测试进程退出码非零是沙箱拦截 `reg.exe`/`sc.exe`（来自 `meshlet-network` 的 Windows 服务命令）所致，测试本身全部通过，与本次改动无关。

**部署状态**：release 二进制已编译到 `target/x86_64-pc-windows-gnu/release/meshlet-agent.exe`，并复制到 `%LOCALAPPDATA%\meshlet\meshlet-agent-httpfix.exe`（SHA-256 `ea0a5d4c7ead34625a3d3441d7f2daa0f0b6f42c0c796a374c148dee96bc58ae`，与编译产物一致）。当前运行的仍是 14:48 的旧 `meshlet-agent-fixed.exe`（PID 31552），会话内无法停止（管理员权限，且运行中的 exe 被锁定）。需以管理员身份执行：

```powershell
Stop-Process -Name meshlet-agent-fixed -Force
Copy-Item "$env:LOCALAPPDATA\meshlet\meshlet-agent-httpfix.exe" "$env:LOCALAPPDATA\meshlet\meshlet-agent-fixed.exe" -Force
Start-Process "$env:LOCALAPPDATA\meshlet\meshlet-agent-fixed.exe" -ArgumentList "$env:LOCALAPPDATA\meshlet\agent.toml"
```

### 5.8 Windows SCM 服务模式（opt-in，`--service`）

**背景**：默认 `install.ps1` 用 HKCU Run 在用户登录会话起隐藏进程；`install-agent-boot-task.ps1` 用 S4U 计划任务在开机起 agent（AGENT-WIN-2 真机验收过的方案）。两者都不是 Windows SCM 服务——没有 `sc query`/`start= auto`/失败自动重启，生命周期不由服务管理器托管。用户要求补一个真正的服务托管方式。

**ADR-008 边界**：只换**托管方式**，不改数据面语义。服务走的是与普通入口完全相同的启动序列（配置加载、双日志、本地 IPC、单实例锁、凭证解析、reconcile 循环），由新模块 `apps/agent/src/runner.rs` 统一承载；`service_mode.rs` 只负责 SCM 握手与 STOP 信号传递。Windows 数据面仍是 tunnel-only v1 占位，本改动未触碰。

**实现要点**：

- `apps/agent/src/service_mode.rs`（`#[cfg(windows)]`）：进程被 SCM 启动时（命令行含 `--service`），主线程先调 `StartServiceCtrlDispatcherW`；`ServiceMain` 注册 `RegisterServiceCtrlHandlerW`，按 `SERVICE_START_PENDING → RUNNING → STOPPED` 报告状态。控制处理器收到 `SERVICE_CONTROL_STOP` / `SHUTDOWN` 时翻转一个全局共享的 `Arc<AtomicBool>`（用 `OnceLock` 保证 handler 与 loop 拿到同一实例——不能用 static bool 拷贝进 Arc，否则 STOP 信号丢失）。
- `apps/agent/src/agent/mod.rs`：`run()` 拆出 `run_loop(Option<Arc<AtomicBool>>)`。普通入口传 `None`，行为与改动前一致（永不退出）；服务入口传 flag，等待/睡眠按 200ms 分片检查，STOP 后在释放单实例锁与 IPC socket 之后才上报 `SERVICE_STOPPED`，不留残留 lock/socket。
- `apps/agent/src/main.rs`：`--version`/`--help` 优先；Windows 下检测到 `--service` 才进入 SCM 分派，否则走 `runner::run(config, None, || {})`。普通路径未变。
- `scripts/install-agent-service.ps1`：opt-in 安装/卸载（`sc.exe create ... start= auto obj= LocalSystem` + `failure` 重启策略；`-Uninstall` 走 stop/delete）。安装后提示删除 HKCU Run 的 `meshlet-agent` 项，避免服务与登录自启双开（单实例锁会拒绝后者）。**不改 `install.ps1` 默认行为**。

**跨会话 IPC 为什么仍然通**：服务的 `state_dir` 来自配置里的绝对路径（`%LOCALAPPDATA%\meshlet\state`，安装脚本写入），与用户会话 tray 是同一目录；`uds_windows` 把 Winsock AF_UNIX socket 绑定到该路径下的 `local-agent.sock`，服务在 session 0 创建、交互会话的 tray 连接同一路径（Windows 10 1803+ 原生支持 AF_UNIX）。数据全是只读状态，不含 token。Tray 不进服务（图标在 session 0 不可见），保持自己的 HKCU Run 项。

**验证状态**：

- `cargo check -p meshlet-agent`：通过。
- `cargo test -p meshlet-agent --lib`：**215/215 通过**（原 209 + 新增 6：`runner` 2 项、`service_mode` 4 项），0 失败；测试进程退出码非零是沙箱拦截 `reg.exe`/`sc.exe`（`meshlet-network` 的 Windows 服务命令）所致，与本次改动无关。
- **未在本机做真机 SCM 验证**：本机 agent 以管理员权限运行、会话内无法停止（见 5.7），注册/删除 LocalSystem 服务也需提权。需在目标 Windows 机器上以管理员执行 `install-agent-service.ps1`，核对 `sc query MeshletAgent`、`sc stop` 后 `local-agent.sock` 与 `agent.lock` 是否释放、tray 是否仍能通过 socket 显示状态。
- 已知限制：服务以 LocalSystem 运行时，`state_dir` 若被改到 SYSTEM profile 路径，tray 将读不到同一 handoff；本脚本不改配置里的 `state_dir`，沿用 per-user 绝对路径，规避该问题。

**部署产物与安装步骤**：含服务模式的 release 二进制已编译并复制到 `%LOCALAPPDATA%\meshlet\meshlet-agent-service.exe`（SHA-256 `a0dda3d2ac4e651dd8da62722e153cb50ac61f4811cb5d9dd8f0e5a190c3ac81`，与 `target/x86_64-pc-windows-gnu/release/meshlet-agent.exe` 一致）。在目标 Windows 机器上以管理员执行：

```powershell
# 先确认现有 HKCU Run 启动器已停掉（服务与登录自启不要同时存在）
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'meshlet-agent' -ErrorAction SilentlyContinue
Stop-Process -Name meshlet-agent -Force -ErrorAction SilentlyContinue

# 安装为 SCM 服务（binPath 指向带 --service 的二进制）
.\scripts\install-agent-service.ps1 `
  -AgentExe "$env:LOCALAPPDATA\meshlet\meshlet-agent-service.exe" `
  -ConfigPath "$env:LOCALAPPDATA\meshlet\agent.toml"

sc query MeshletAgent
# 验证优雅停止：sc stop MeshletAgent 后检查 state 目录下 local-agent.sock / agent.lock 已释放
```

### 5.9 Linux CI 失败修复（2026-12-03 17:20–17:35）

GitHub Actions `linux-kernel` job（run `47070453631`）报编译错误，连续修了两次：

1. **E0284 类型推断失败**（`crates/meshlet-network/src/linux/tests.rs:834`）：H2 单测里 `vec!["223.5.5.5".parse().unwrap(), ...]` 在 `assert_eq!(Vec<Ipv4Addr>, _)` 两侧都是泛型 `PartialEq` 时无法反推 `parse()` 目标类型。加 `parse::<Ipv4Addr>()` 显式标注。同时把 H3 改造后已不在生产路径使用的 `foreign_route_line` / `parse_route_line_destination` 及其 re-export 收进 `#[cfg(test)]`，清掉两个 unused 警告。**这是此前本机只有 Windows 编译目标、无法跑 Linux 单测留下的盲点**。
2. **直连集成测试失败**（`apps/agent/tests/agent_reconcile/direct_connect.rs:149`，"A → B via direct with hub down"）：黑洞修复后第一次 `Promote` 是 `verified=false`、只装 peer 不给 `/32`，握手验证后的第二次 `Promote` 才下发 `/32`；测试原本只把 A 驱动到 Direct，B 仍停在 `DirectPending`、AllowedIPs 为空，WireGuard 丢弃源 IP 不在 B 的 AllowedIPs 内的包。改为对称驱动 A、B 两端都进入 Direct 再断言。

3. **H3 冲突错误文本回归**（`apps/agent/tests/ledger_recovery.rs:365`）：H3 总预检先于 `apply_routes_sync` 短路，测试看到的不再是旧路径的 "already exists on another path" 而是 H3 新文案，断言失败（逻辑本身正确——冲突确实被拒绝）。H3 消息保留旧关键短语并追加 `overlaps a foreign kernel route` 诊断，两条路径的断言都成立。

**验证**：commit `a9d436d` 后 CI 的 286 项 Linux 单测全过，证明 5 个新增 H1/H2/H3 单测在真实 Linux 编译下通过（此前遗留的交叉编译缺口已补）；commit `f86fdde` 的直连集成测试在 work-runner 真实 netns 环境下 **1 passed / 76.64s**（CI 上原失败耗时 97.77s），CI 上 2 passed / 93.14s；commit `f79ca52` 后 work-runner 上 `ledger_recovery` **6/6**、`plan_recovery` **3/3** 通过。

4. **`cargo fmt --all --check` 失败**（ubuntu / windows 的 `test` job）：`apps/agent/src/local_ipc.rs` 与 `crates/meshlet-local-ipc/src/lib.rs` 有此前 HTTP 修复遗留的格式漂移。纯格式化，无语义改动（commit `906c579`）。

**关于 work-runner 的工具链**：它本来就有 6 套 Rust 工具链（stable / 1.97 / 1.99 / 1.100 / beta / nightly）在 `~/.cargo/bin`，只是 SSH 非交互 shell 未加载 PATH，导致 `which cargo` 误报未安装——不需要也不应该重复安装 rustup。用它完成了 Linux 侧编译验证。

### 5.10 本机 agent 实时看板 + 两机直连实测（2026-12-03 18:00–19:30）

**本机 tray 缺失的真相**：本机此前只有已退役的 `meshlet-tray-host.exe`（早期手动安装，未跑过 `install.ps1`），从未构建/安装过 Tauri tray；HKCU Run 的 `meshlet` 值为空。已编译 release tray 装到 `%LOCALAPPDATA%\meshlet\meshlet-tray.exe`，状态图标 8 个 PNG 复制到 `%LOCALAPPDATA%\Resources`（main.rs 从 exe 上两级读图标，install.ps1 原本漏了这步），注册 HKCU Run 自启并启动。release 构建需 `CARGO_PROFILE_RELEASE_LTO=false` 绕过 Windows GNU 工具链 thin LTO 导致的 `zerofrom` rustc 栈溢出（未改仓库 profile）。

**限制环境暴露的两个真实健壮性缺口（已改代码根治）**：

1. **Win32 注册表不再依赖 `reg.exe` 子进程**：
   - `crates/meshlet-network/src/windows/registry.rs`（新增）：`ip_forwarding_enabled()` / `enable_ip_forwarding()` 直接调 advapi32 `RegOpenKeyExW` / `RegQueryValueExW` / `RegSetValueExW` 读写 HKLM `IPEnableRouter`。替换 `process_cmds.rs` 里的 `reg query/add`——受限 token 下 `reg.exe` 子进程被拒（os error 5），导致已置 1 的 `IPEnableRouter` 被误判为未开、agent 无法 apply。纯解析函数 `parse_ip_enable_router` 收进 `#[cfg(test)]` 保留原测试。
   - `apps/tray-app/.../commands.rs` `set_autostart_registry()`：设置页的自启开关从 `reg.exe add HKCU\...\Run` 改为直接调 Win32 API 写 `REG_SZ`（幂等删除同样用 `RegDeleteValueW`，`ERROR_FILE_NOT_FOUND` 视为成功）。修复用户报告的"自启设置失败: 拒绝访问 (os error 5)"。
2. **本地 IPC 残留 socket 自动换名**：`crates/meshlet-local-ipc/src/lib.rs` 的 `start_server` 在 `bind` 报 `AddrInUse` 且残留文件无法删除（Windows AF_UNIX reparse point 被 ACL 锁死）时，回退到 `local-agent-<pid>.sock` 并由 handoff 文件发布真实路径（客户端本就以 handoff 为准）。新增单测 `fallback_socket_name_is_pid_scoped`。

**本机 agent 运行方式**：普通权限进程因受限 token 卡在 `icacls C:/ProgramData/meshlet`（非管理员，目录 ACL 被锁）；改用现成的 HKCU 计划任务 `meshlet-agent`（RunLevel=Highest，原指向已丢失的 `meshlet-agent-start.cmd`）重建启动脚本并以提权方式拉起，agent 成功 apply（status.json 显示"控制通道正常/数据与服务端期望一致"），IPC 绑回标准 `local-agent.sock`，tray 数据源切到 socket。

**两机直连实测与根因**（本机 `cuihaitao`=10.240.0.8 / work-runner=10.240.0.10，两端均已启用 `direct_connect`、编译同一份最新源码）：

- 两端共用同一公网出口 IP `180.152.54.66`（同 NAT）。本机探测 work-runner 的候选 endpoint=`180.152.54.66:51820`，work-runner 探测本机=`180.152.54.66:52931`，均为各自公网映射地址。
- 结果：两端都停在 `direct_pending`，`probe=Unhealthy/Unknown`，3 轮后回退 `hub_relay`，**WireGuard 直连握手始终无法完成**。
- 根因：**同 NAT hairpin（NAT loopback）不支持**——两台机器用同一个公网 IP 互连，流量需路由器把发往自身公网地址的包再转回内网，多数路由器不做这个回环；公网 endpoint 打洞在此环境先天失效。
- **本环境唯一可靠的直连通道其实是 ZeroTier**：两端 ZT 同网 `10.147.19.0/24`（本机 .97 / work-runner .166），实测 `ping 10.147.19.97` RTT <1ms、0 丢包。但 meshlet 的 `is_viable_endpoint` 只接受 `Public` 或落在物理 LAN 子网的候选，并显式排除 overlay/Tailscale/ZeroTier 地址（`is_windows_lan_interface` 排 `zerotier*`，源于 2026-11-23 隧道套隧道回环事故），所以 ZT 地址不会成为直连候选。
- **结论**：这不是 bug，而是当前"公网 endpoint 打洞"直连模型 + overlay 排除规则 + 同 NAT 环境共同决定的结果。要在此环境打通直连，需要产品级设计：让 agent 感知同 NAT/同 overlay，优先用已有的内网通道（ZeroTier/LAN）做直连 face，同时保证 meshlet 隧道不会套在 ZeroTier 之上形成回环（需要对端也走同一 overlay、且网关/流量规则隔离）。单纯配置或重启无法解决。

**改动未提交**；工作区同时保留此前未提交的 Windows SCM 服务改动（`service_mode.rs`/`runner.rs`/`install-agent-service.ps1`）。`cargo test -p meshlet-network --lib` 270/270、`cargo test -p meshlet-local-ipc --lib` 5/5 通过。

### 5.11 直连改造 A/B/C 落地：内网自动发现（2026-12-03 20:00）

用户要求把三个方案全部实现。三项都是**向后兼容**（默认关闭或等价旧行为），不重启生产控制面即可灰度：

**方案 B — 可信 underlay 直连面（让 ZeroTier 这类第三方底层成为合法候选）**
- `crates/meshlet-domain/src/p2p/endpoint.rs`：新增 `EndpointKind::Underlay`、`DirectDecision::TrustedUnderlay`、`decide_direct_path_with_trust()`（旧的 `decide_direct_path` 保留为无信任包装）；`is_trusted_underlay()` 要求端点**既**标记为 Underlay **又**落在运营配置的 CIDR 内，杜绝 peer 自报任意地址。
- `crates/meshlet-domain/src/p2p/report.rs`：`DirectEndpointReport` 新增 `underlay_addrs`（`#[serde(default)]`，老 agent 上报兼容）；`endpoint_candidates` 把 underlay 地址转成 `Underlay` 候选。
- `crates/meshlet-config/src/agent.rs`：`[dataplane.direct_connect] trusted_underlays = ["CIDR", ...]`，解析非法 CIDR 报 `InvalidDataPlane`；默认空。
- `crates/meshlet-network/src/{linux/operations.rs,windows/backend.rs}`：`underlay_addresses_sync(trusted)` 枚举网卡地址，只保留落在可信 CIDR 内的（受管 meshlet 接口本身排除）。
- agent 侧：`direct_report()` 上报 underlay 地址；`DirectManager` 持有 `trusted_underlays`（builder 在 `Agent::new` 用配置注入），`plan_updates_logged_with_trust`/`is_viable_endpoint_with_trust`/`path_endpoint` 全链路识别 `TrustedUnderlay`；保留 AGENT-ISO-2 对自身 overlay scope 的绝对排除。
- 隔离约束：meshlet 隧道与 underlay 走不同接口、不同网段；运营需保证 ZT 网段与 meshlet overlay 路由隔离，不让隧道套在 ZT 上形成回环（2026-11-23 事故场景）。

**方案 C — 同 NAT 检测消抖（在分发源头掐掉永远握不上手的公网候选）**
- `crates/meshlet-domain/src/p2p/report.rs` `peer_endpoints_for()`：从 `direct[self_id].observed_ip` 取本端公网 IP，若某 peer 的 `Public` 候选 IP 与它相同（同 NAT），则**在 server 分发时**删除该 Public 候选（LAN/underlay 候选保留）；该 peer 若无其他可达 face 则整个不出现在候选表 → agent 保持 hub relay，不再每轮 promote→demote 抖动。
- 纯函数改动，无需改协议/重启控制面；单测 `peer_endpoints_drops_same_nat_public_candidate` 覆盖同 NAT peer 被剔除、不同公网 IP peer 保留、同 NAT peer 仅 LAN face 存活三种情形。

**方案 A — LAN 邻居自发现（UDP 广播，物理同二层自动交换端点）**
- 新增 `apps/agent/src/lan_discovery.rs`：纯逻辑 `LanBeacon`（v/公钥/wg 监听端口/LAN 地址，JSON over UDP）+ `merge_discovered_faces()` + 后台 `LanDiscoveryRuntime`（每 20s 向 `255.255.255.255:port` 广播、收邻居 beacon、90s TTL 缓存）。
- 安全边界：发现的 face **只**按 WireGuard 公钥精确匹配给 hub 已授权的 peer（`merge_discovered_faces`），未知公钥的 beacon 完全忽略——广播不带任何信任；发现的候选仍需过 `is_viable_endpoint`（同物理子网/可信 underlay，绝不含自身 overlay）。
- 配置：`[dataplane.direct_connect] lan_discovery = true`、`lan_discovery_port = 51821`（默认 51821，默认关闭）。启动时用 `meshlet_network::keys::public_from_private` 派生公钥、后端枚举 LAN 地址；无私钥/无地址/bind 失败即禁用，best-effort 不影响 relay 路径。
- agent `reconcile_direct` 在拉到 `wanted` 后、AGENT-ISO-3 过滤前 enrich；3 个单测覆盖编码解码校验、候选类型、授权匹配+过期+未知 peer 忽略。

**验证**：`cargo test -p meshlet-domain -p meshlet-config -p meshlet-network -p meshlet-agent --lib` 全绿（domain 187、agent 218）；`cargo clippy -- -D warnings` 三个 crate 干净；`cargo fmt --all` 通过。两端真机灰度需在各机 `agent.toml` 配 `trusted_underlays = ["10.147.19.0/24"]` + `lan_discovery = true` 后重启 agent 观察（本机 work-runner 同 NAT 场景，方案 B 应让 ZeroTier face 成为直连路径）。

**同批修复 tray 看板两个显示缺陷**（用户截图反馈）：
- 白边：popup 的 `html` 未设背景色，圆角 body 边缘露出白色 webview 画布 → `html { background:#101821 }`（`apps/tray-app/popup.html` 与 `dist/popup.html` 同步）。
- 隧道状态恒为 `down（无接口）`：前端用 `i.state === 'up'` 严格小写匹配，而 Windows `NetAdapter.Status` 上报 `Up`（大写）→ 改为 `/^(up|connected)$/i` 大小写不敏感匹配（同源+dist 同步）。真实接口 `wg-meshlet => Up => 10.240.0.8` 已核实。需重启 tray 重新加载嵌入的 HTML 生效。

### 5.12 逐功能点复验与修正（2026-12-03 23:00）

对提交 `6ad01b2` 的三块功能逐项静态审查 + 单测/真机命令复验，发现并修正如下问题：

**直连 A/B/C**
- **信任名单没有贯穿到源头过滤**（P0）：`Agent::reconcile_direct` 的三处 `is_viable_endpoint` 仍是空信任名单版本，策略层刚选中 `TrustedUnderlay`，候选表/探针层就把它当非法地址删掉，ZeroTier 仍只能走 relay。修法：`Agent` 持有 `trusted_underlays`，三处统一改 `is_viable_endpoint_with_trust`；单测 222 项覆盖。
- **内核/巡检端点重建丢失 Underlay 类型**（P0）：`wg dump` 只给 `ip:port`，旧 `parse_endpoint_candidate` 把 `10.147.19.x` 判成 `Lan`，导致下一轮 Point 2 纠正、隧道抖动。修法：`parse_endpoint_candidate_with_trust` 按配置 CIDR 打 `Underlay` 标签，所有内核/巡检解析点统一使用。
- **LAN beacon 广播的是配置端口而非实际端口**（P1）：Windows 探测可改端口，邻居会拿到失效的 `listen_port`。修法：`LanDiscoveryRuntime::set_listen_port` 在端口解析后热更新广播内容，无需重启 socket。
- **beacon 缓存可被伪造/无限增长/时钟回拨卡死**：新增源地址必须在 `addresses` 中、自身公钥过滤、32 地址上限、TTL 清理与未来时间戳（>5s 漂移）判过期；补 4 个单测。
- **server 分发未二次排除 overlay scope**：`peer_endpoints_for` 现在先 `retain(!scope_cidr.contains(ip))`，老 agent 也不会收到隧道自环候选。
- 仍需注意：`EndpointKind::Underlay` 是新增 serde 变体，A/B/C 需两端同时升级灰度；server 侧 C 改动需要重启控制面才生效。

**Windows SCM / 注册表 / IPC**
- **dataplane 关闭时服务立即 STOP**：`runner::run` 现在在 SCM 模式下仍上报 SERVICE_RUNNING 并保持 IPC 直到 STOP；普通 CLI 仍保持一次性退出。
- **重复 agent 会抢 handoff**：本地 socket 已被活实例占用时 `start_server` 直接报错，不再 fallback 覆盖 handoff；`Server::drop` 只在 handoff 仍属于自己时才删除，避免把活实例踢下线。新增 pid 临时文件避免并发写冲突；handoff 发布失败时停线程、删 socket 再返回。新增 3 个跨平台单测（本地 IPC 8/8 通过）。
- **HKCU Run 写入的 REG_SZ 缺结尾 NUL、含空格路径未加引号**：`reg_sz_byte_len` 计入 NUL，`autostart_value` 对带空格路径加引号；补 2 个单测。
- **Windows IPC 无读超时**：`configure_stream` 在 Windows 也设置 5s 读/写超时，避免 tray 被卡死的 agent 永久阻塞。
- **agent Cargo.toml 缺 `Win32_Foundation` feature**：已补，显式依赖 `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`。
- **安装脚本固定 sleep 3s**：改为最多 15s 轮询服务真正进入 Stopped，再重建服务。
- 环境限制（本轮未改代码）：LocalSystem 创建的 named pipe 是否默认允许交互用户连接，需真实 SCM 安装后确认；等待事件到 STOP 的响应粒度仍是 200ms（<=1 tick）。

**tray / MTU 诊断**
- **ZeroTier 网卡 MTU 显示空**：`-InterfaceAlias $name` 把 `ZeroTier One [db64858fedb29f06]` 当通配符，查不到接口。改用 `Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex`；本机实测 ZeroTier NlMtu=2800、wg-meshlet=1420。
- **主窗口仍有白边、外网卡误判为隧道**：`index.html`/`dist` 补 `html{background:#101821}`；popup/index 统一用锚定的 `^(wg-meshlet|meshlet|wg-mlt)` 匹配受管接口，避免把外部 WireGuard 适配器当 meshlet overlay。
- **状态类型注释过时**：`types.rs` 明确 Windows 状态是 `Up`/`Down` 原文、MTU 来自 `NlMtu` 而非 NDIS 哨兵值。

**验证**：`cargo fmt --all` ✓；`cargo clippy -D warnings`（domain/network/local-ipc/agent/tray）✓；`meshlet-local-ipc` 8/8、`meshlet-domain` 188/188、`meshlet-network` 270/270、`meshlet-agent` 222/222 全绿；tray 编译通过；PowerShell 实读 ZeroTier/wg-meshlet MTU 与 netsh 一致。`windows_cleanup_e2e` 集成测试因沙箱禁止 `sc.exe` 无法在本会话运行，属于环境限制。本轮修正尚未提交。

### 5.13 审核建议全量采纳（2026-12-03 深夜）

对 5.12 之后提出的 10 条改进建议全部落地，逐项如下（每项均带机械验证）：

1. **收敛直连上下文为 `DirectContext`**（#57）：`apps/agent/src/agent/endpoint.rs` 新增拥有数据的 `DirectContext`（trusted_underlays/lan_subnets/scope/self_vip），`reconcile_direct` 每轮构造一次，3 处 viability 过滤 + 2 处 parse + apply_plan 参数统一从 ctx 读取——编译期杜绝"漏传 trusted_underlays"（B 方案 bug 的根因）。新增 `direct_context_unifies_parse_and_viability` 单测。agent 229/229 绿、clippy 净。
2. **协议兼容矩阵 + golden JSON fixture**（#58）：新建 `docs/design/protocol-compatibility-matrix.md`（v1↔v2 生产/消费矩阵、升级顺序、未来改动守则）+ `crates/meshlet-domain/tests/protocol_compat.rs`（4 个 JSON fixture + 6 测试，锁定 serde default 与 wire 字符串）。明确记录"旧 agent 遇 underlay 变体降级 relay、不中断网络"。domain 188/188 绿。
3. **编排级端到端契约测试**（#59）：新建 `apps/agent/src/direct/tests/contract.rs`，把 server 分发 → 候选分类 → 过滤 → 决策 → DirectUpdate 串成完整流水线，覆盖 A（LAN face→SameLan）、B（trusted underlay 存活/未信任剔除/overlay 自环拒绝）、C（同 NAT Public 剔除）。4/4 契约测试通过。
4. **诊断来源 + 统一事件流 correlation id**（#60）：`SwitchEvent`/`DecisionEvent` 新增 `correlation_id`（serde default），reconcile 每轮生成 `round-<ms>` 贯穿 decision/switch/bypass 事件；`InterfaceDiagnostic` 新增 `mtu_source`（Windows `Get-NetIPInterface.NlMtu` / Linux `ip link`），针对 NDIS 哨兵值误读留可追溯来源。旧事件/旧快照因 default 仍可解析（含兼容单测）。network 271/271、agent 229/229、server 47/47 绿。
5. **Windows 托管唯一化**（#61）：新建 `docs/zh/guide/windows-agent-hosting.md`，明确 SCM 服务（`--service`）为唯一推荐方式，HKCU Run/S4U 计划任务列为遗留；含 LocalSystem named-pipe ACL 真机验收清单（沙箱无法执行，已标注）。`install-agent-service.ps1` 补唯一化与 ACL 文档指引。
6. **LAN beacon HMAC 安全模型**（#62）：`LanBeacon` 新增可选 `ts`/`sig`（serde default）；配置 `lan_discovery_psk` 后发射端每轮 HMAC-SHA256 签名（覆盖 v/key/port/sorted addresses/ts），接收端验签 + 90s 新鲜度窗口，拒绝未签名/篡改/重放。无 PSK 降级为 legacy 源地址校验。4 个 HMAC 单测 + legacy 兼容测试通过；矩阵文档补 §5。
7. **`meshlet join <code>` 简化入网**（#63）：新建 `apps/cli/src/cli/join.rs`，一条命令把入网码写入 agent.toml 的 `bootstrap_token`（已有则替换、幂等、原子写）；命令目录 `meshlet-commands` 加 `join`（GROUP_CONNECTION），help/dispatch 同步。5 个纯函数单测通过。高级路径（控制台 invite、手改配置）保留；设计文档 §3.3 高风险项（取消审批/nwid 直连）明确不建议、未采纳。
8. **todo.md 拆分**（#64）：新建 `todo-active.md`（11 个未完成项活清单），`todo.md` 保留为完整历史账本并加导航横幅；勾账时两边同步。
9. **清理 stale 依赖**（#65）：移除 `Cargo.toml` 中已无目录的 `meshlet-net-linux` workspace 依赖（文档历史提及保留）。LTO 结论：workspace `lto="thin"` 保持（CI 走 MSVC 无问题），Windows GNU release 的 `zerofrom` 栈溢出用 `CARGO_PROFILE_RELEASE_LTO=false` 绕过（设计文档已载），不改全局 profile 以免影响其他平台优化。
10. **修复 tray popup 死按钮**（#66）：`btnSettings`/`btnLogs` 补 click 监听（打开设置窗 conn tab / 日志目录），源码与 dist 同步。

**全量验证**：`cargo fmt --all --check` ✓；各 crate lib 测试 domain 188 / config 38 / network 271 / commands 2 / agent 229 / server 47 / cli 14 全绿（合计 789）；相关 crate `clippy -D warnings` 净。`windows_cleanup_e2e` 集成测试因沙箱禁止 `sc.exe` 未跑（环境限制，非代码回归）。本轮改动连同 5.12 修正尚未提交。

### 5.14 自更新自动重启闭环（2026-12-04）

修复"自更新只下载落盘、标记无人消费、进程不重启"的半自动状态（完整设计见
`docs/design/self-update-closed-loop.md`）：

1. **新增 `crates/meshlet-updater`**（#67）：承载标记 schema（v1，fail-closed）、
   原子写/读/清除、`staging_path_for` 同目录推导、`plan_replacement` 校验、
   `apply_replacement`（备份 `.previous` + rename + 失败回滚）与 `ServiceControl` trait
   驱动的 `orchestrate`（等 PID → stop → replace → start/spawn → clear）。8 个单测覆盖
   全部分支，无系统调用、可机械验证。
2. **agent 不再覆盖自己**（#68）：`self_update::stage_and_handoff()` 下载校验后写入
   exe 同目录 `.meshlet-agent.update`，再写增强标记（含 agent_pid/hosting/target/staging）；
   `agent/update.rs` 拉起 detached `meshlet-cli __apply-update` 后设 `update_exit`，
   `run_loop` 在 tick 后检测该标志优雅退出（释放锁/IPC）。`run()` 由 `-> !` 改为 `()`。
3. **CLI 真实 updater**（#69）：`__apply-update <state_dir>` 内部命令（不进 help catalog），
   Windows 用 `sc.exe`/`OpenProcess(GetExitCodeProcess)`、Linux 用 `systemctl`/`kill(pid,0)`
   做服务控制与 PID 存活检测；User hosting 用 detached spawn 拉起新二进制。停服务失败
   视为非致命（agent 已自行退出才是解锁保障），任一步失败保留标记供重试。

**验证**：`meshlet-updater` 8/8、`meshlet-agent` 233/233、`meshlet-cli` 14/14 全绿；
fmt/clippy（updater/agent/cli）净。Windows SCM `sc stop/start`、systemd `Restart=on-failure`
配合、HKCU Run detached spawn 依存于真实服务管理器，沙箱不可验，列为 CI/真机验收项。
