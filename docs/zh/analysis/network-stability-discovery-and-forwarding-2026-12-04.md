# 网络稳定性、低延迟发现、SSH 与服务转发现状（2026-12-04）

> 本文依据 `main` 分支 `0e36ba7` 及本次 trusted-underlay 修复整理。结论分为代码实现、自动化验证和真机验收三类；代码存在不等于跨节点场景已经验收。

## 结论速览

- **稳定性**：采用 hub relay 保底、直连握手验证后接管流量、异常回退和重试退避。直连是增益，不是 relay 的前置条件。
- **低延迟**：已在 direct 候选之间实现 RTT/丢包评分和迟滞切换；没有把 hub relay 放入同一评分表，因此不是全局最低 RTT 选路。
- **自动发现**：心跳上报、hub 观察公网地址、同 NAT 公网候选抑制均已实现；LAN UDP 广播发现默认关闭。
- **可信 underlay**：ZeroTier/Tailscale 类网络可通过 CIDR 显式信任。本次修复了 agent 编排层仍用空信任列表、提前删除 underlay 候选的问题。
- **SSH config**：已实现全网节点 SSH Host 片段生成和 `Include` 管理，默认关闭。
- **服务转发**：TCP/UDP PortForward 已支持“A 的监听端口 → B 的指定地址和端口”；跨节点实网验收仍需单独执行。

## 1. 网络稳定性机制

### 1.1 relay 保底与两阶段直连

`apps/agent/src/agent/direct.rs` 的 `reconcile_direct` 把直连作为增益处理：候选获取、LAN 枚举、握手读取或 `wg set` 失败只记录错误，不中断 hub relay。

`apps/agent/src/direct.rs` 的 `DirectUpdate::Promote` 分两阶段执行：

1. 第一次只安装 direct peer，`AllowedIPs` 为空，允许 WireGuard 握手但不接管业务路由。
2. 获得新鲜握手证据后，才安装对端 overlay `/32`，由最长前缀路由接管该节点流量。

因此，发现一个 endpoint 不会立即把流量切到未验证路径。

### 1.2 健康检查、回退与防震荡

`crates/meshlet-domain/src/p2p/link.rs` 和 `crates/meshlet-network/src/probe.rs` 共同实现：

- direct 状态机每 30 秒运行，pending 最多等待 3 轮。
- 握手年龄不超过 180 秒才允许晋升，直连健康窗口为 240 秒。
- direct peer 使用 15 秒 persistent keepalive。
- 中位 RTT 不低于 800ms、丢包率不低于 20%，或窗口尾部连续 3 次丢失时，当前 direct 路径被视为劣化。
- 连续退会触发 30 秒起步、最高 15 分钟的指数退避，避免 promote/demote 高频震荡。

样本不足或没有可用 ICMP 基线时有豁免；WireGuard 握手仍是最终存活证据。这意味着 ICMP 被拦截时仍可建立直连，但 RTT 最优切换能力会下降。

### 1.3 控制面、hub 和内核恢复

- `apps/agent/src/server.rs`：控制面禁用环境代理，连接超时 5 秒、总超时 15 秒。
- `apps/agent/src/agent/mod.rs`：默认 30 秒轮询，失败指数退避；Linux netlink 和 Windows 地址变化会立即唤醒，网络事件有 1 秒防抖。
- `apps/agent/src/agent/plan_adapter.rs`：hub keepalive 最低 25 秒。
- `apps/agent/src/agent/hub_failover.rs`：多个 hub endpoint 在握手超过 60 秒时轮换；首次无握手有宽限期。
- `crates/meshlet-network/src/linux/operations.rs`：写内核前检查物理接口劫持、overlay 吞网关/DNS/LAN 和外部路由冲突。
- `apps/agent/src/agent/reconcile.rs`：应用失败恢复 last-good plan，并重新读取内核状态。
- `apps/agent/src/agent/mod.rs`：每轮修复外部 overlay 隔离，避免隧道套隧道。

Windows SCM 自动启动和失败重启代码已经存在，但尚不能替代 Windows 真机服务管理验收。

## 2. 更低延迟路径如何自动发现和切换

### 2.1 候选来源

1. **心跳**：agent 上报 WireGuard 监听端口、物理 LAN 地址和显式可信 underlay 地址。
2. **hub 观察**：公网地址来自 hub 看到的 HTTP 来源，而不是 agent 自报。
3. **LAN 广播**：同二层节点可通过 UDP beacon 补充已授权 peer 的 LAN face。
4. **内核 roaming**：已管理 peer 的实际 WireGuard endpoint 可进入候选表，但仍须通过可达性和安全过滤。

同 NAT 节点的 Public 候选在 server 分发时删除，避免不支持 NAT hairpin 的环境中反复 promote/demote；LAN 和 underlay 候选保留。

### 2.2 初次选择与动态切换

`crates/meshlet-domain/src/p2p/endpoint.rs` 的优先级为：

```text
同 LAN → trusted underlay → 公网打洞 → relay
```

同类别按 IP、端口确定性排序，不是按初次 RTT 排序。

后台探测每 5 秒一轮，保留 20 个样本，评分公式为：

```text
score = median_rtt × (1 + 10 × loss_rate)
```

候选评分至少比当前路径好 30%，且连续 3 次更好才切换，默认冷却 30 秒。实现位于 `crates/meshlet-network/src/probe.rs`，agent 在 `apps/agent/src/agent/direct.rs` 中把 direct 候选交给探测器。

**边界**：评分只比较 direct 候选，不比较 direct 与 hub relay。因此 direct 20ms、relay 10ms 时，不会仅因 relay 更快而自动回退。若产品目标改为“全局最低 RTT”，需要把 relay 纳入统一探测和评分，同时设计 relay 抖动、额外负载和切换安全策略，不能只改一个排序函数。

## 3. LAN 与可信 underlay 配置

### 3.1 LAN 自动发现

```toml
[dataplane.direct_connect]
enabled = true
listen_port = 51820
lan_discovery = true
lan_discovery_port = 51821
```

`apps/agent/src/lan_discovery.rs` 每 20 秒向 `255.255.255.255:51821` 发送 JSON beacon，邻居记录 90 秒过期。beacon 包含版本、WireGuard 公钥、WG 端口和 LAN IPv4。

安全边界：

- 只按精确 WireGuard 公钥补充 hub 已授权 peer。
- 未知公钥不会引入新节点。
- 发现的 face 仍须通过 overlay 排除和可达性过滤。

当前限制：

- 只发现 IPv4 同二层广播域，不是跨网段发现。
- 需要自行放通 UDP 51821；自动防火墙规则只覆盖 WireGuard `listen_port`。
- beacon 地址和配置端口在启动时采集，DHCP 改地址或 Windows 实际端口回退后不会立即刷新。

### 3.2 可信 underlay

两端都配置实际使用的第三方网络 CIDR，例如：

```toml
[dataplane.direct_connect]
enabled = true
listen_port = 51820
trusted_underlays = ["10.147.19.0/24"]
```

候选必须同时满足：

- server 下发的类型是 `underlay`；
- 地址落在本端配置的 `trusted_underlays` CIDR 内；
- 地址不属于 meshlet 自身 overlay scope。

仅把地址标为 `underlay` 不足以获得信任；即使把 meshlet overlay CIDR 加入配置，overlay endpoint 也仍然被拒绝。

**2026-12-04 修复**：`reconcile_direct` 的服务端候选过滤、候选表合并过滤和 roaming 后重合并过滤，统一调用带 `trusted_underlays` 的 `is_viable_endpoint`。此前三处调用使用空信任列表，导致候选在进入已经支持 underlay 的 `DirectManager` 之前就被删除。

运营仍需保证第三方 underlay 与 meshlet overlay 使用不同接口和网段，并保持路由隔离，避免封装回环。

## 4. SSH config 生成

该功能默认关闭。server 负责下发全网 Active 节点别名，agent 负责写本机文件。

```toml
# server.toml
[ssh_config]

[ssh_config.overrides.node-b]
alias = "node-b"
user = "cui"
port = 22
```

```toml
# agent.toml
[ssh_config_sync]
enabled = true
manage_include = true
target_homes = ["/home/cui"] # root 服务写普通用户 home 时按需配置
```

生成 `~/.ssh/meshlet.conf`：

```text
Host node-b
    HostName 10.240.0.22
    Port 22
    User cui
```

实现位于 `apps/server/src/device_plan.rs` 和 `apps/agent/src/ssh_sync.rs`：

- Host 片段原子写入、权限为 `0600`，重复执行保持幂等。
- 节点移除后，下一轮同步删除对应 Host 块。
- `manage_include=true` 时把 `Include meshlet.conf` 放到 `~/.ssh/config` 首行。
- 第一次管理现有 config 前创建一次 `config.meshlet.bak` 备份。
- 同步状态写入 `{state_dir}/ssh-sync.json`。

该功能不管理私钥、`known_hosts` 或 sshd。hub 不可用时只能回退生成本机条目，不能生成完整的全网节点表。

## 5. 转发服务到其他节点的指定端口

在 console `/publish` 的 **Port forwards** 中添加入口设备、监听地址和 backend；也可以调用：

```http
POST /api/v1/networks/{network_id}/publish/forwards
```

```json
{
  "device_id": "A-device-id",
  "protocol": "tcp",
  "listener_address": "10.240.0.11:15432",
  "backend_address": "10.240.0.22:5432",
  "allowed_source_cidrs": ["10.240.0.0/16"],
  "allowed_bearer_tokens": [],
  "enabled": true
}
```

流量路径为：

```text
客户端 → A:10.240.0.11:15432 → A agent → B:10.240.0.22:5432
```

server 的 `apps/server/src/publish/crud.rs` 不限制 backend 必须是 loopback；`crates/meshlet-publish/src/forwarding.rs` 负责 TCP/UDP 转发。

配置注意事项：

- B 的服务必须监听 overlay IP 或 `0.0.0.0`，并放通本机防火墙。
- 如果 B 只监听 `127.0.0.1:5432`，应把 B 选为入口设备，listener 使用 B 的 overlay 地址，backend 填 `127.0.0.1:5432`。
- listener 建议绑定 overlay IP，不要盲目使用 `0.0.0.0` 和 `0.0.0.0/0`，避免暴露到物理网络。
- 原始 TCP/UDP 没有 HTTP Authorization 头，访问控制应主要依靠 source CIDR。
- 当前 UDP 是单 socket 串行收发，不是完整的多客户端 UDP session NAT。

现有自动化覆盖 loopback 转发；A→B 跨节点指定端口仍需要实网验收，不能仅凭单元测试声明已经验收。

## 6. 本次修复的自动化验证

- `cargo fmt --all -- --check`：通过。
- `cargo test -p meshlet-agent --lib -- --test-threads=1`：217 个测试通过。
- `cargo clippy -p meshlet-agent --all-targets -- -D warnings`：通过。
- `cargo test -p meshlet-agent --test agent_reconcile direct_connect::agent_trusted_underlay_establishes_direct_connect -- --exact --nocapture --test-threads=1`：1/1 通过，用时 37.37 秒。
- `pnpm run docs:build`：通过，包含新页面导航和死链检查。

新增单元测试覆盖未配置信任时拒绝 underlay、配置 CIDR 后接受 underlay、伪造 LAN 标签不获得信任、overlay 在配置信任后仍被拒绝，以及 `DirectManager` 生成 underlay `Promote` 动作。netns 用例已在 Linux 本机实际执行，覆盖 agent 拉取候选、两阶段状态机、真实 WireGuard 握手，以及 hub endpoint 中断后的双向 overlay 流量。该结果证明受控网络拓扑中的端到端行为，不替代 ZeroTier/Tailscale 真机环境验收。

## 7. 仍需区分的验证边界

- Windows SCM 服务安装、自动启动和崩溃恢复需要 Windows 真机验证。
- trusted underlay 的自动化测试可以证明候选筛选、状态机和受控网络拓扑中的行为；ZeroTier/Tailscale 真机路由隔离仍需运营环境验收。
- LAN discovery 需要真实或受控二层广播域验证，尤其要检查 UDP 51821 防火墙和地址变化行为。
- SSH 文件生成已有单元测试，但实际登录仍依赖目标机 sshd、密钥和主机密钥配置。
- PortForward 的跨节点 TCP/UDP、多客户端 UDP 和来源 CIDR 限制需要独立验收。
