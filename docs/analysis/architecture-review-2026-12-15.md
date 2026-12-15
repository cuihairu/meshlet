# 架构评审、竞品定位与目标架构（2026-12-15）

> 依据：meshlet `main@d27b371` 实际代码逐模块走读；EasyTier 官方文档与 `easytier-core/main`
> 源码（hole_punch/route/tunnel/secure-mode/ACL）核查；Tailscale / NetBird / ZeroTier 依据
> 官方公开资料（细节未逐条复验，引用前需核对）。本文是分析结论账本；配套竞品旧文
> `docs/analysis/easytier-comparison.md` 对 EasyTier 现状（打洞事务/ACL/Secure Mode）已过时，
> 以本文为准，旧文按红线不改原文。

## 1. 总结论

**当前架构方向合理，不需要推倒重来；但 Meshlet 的工程复杂度已明显超过其底层连通能力。**

- Meshlet = 「可治理的自托管 WireGuard 控制系统」：审批、IPAM、修订、回执、回滚、审计、
  服务发布是核心价值；hub 是可信解密点。
- EasyTier = 「连通性优先的分布式组网引擎」：打洞、多协议传输、分布式路由更成熟。
- 若目标只是「装好即通」，EasyTier/NetBird 现阶段更省事；若要「连通且可证明、可回滚」，
  Meshlet 值得继续。

## 2. Meshlet 做得好的（代码证据）

1. **配置一致性闭环**：desired/applied 分离、agent 内核回读、按设备回执、server 全网收敛判断
   （`crates/meshlet-domain/src/config_state/`、`apps/agent/src/agent/reconcile.rs`、
   `apps/server/src/convergence.rs`）——比 NetBird 的管理面深一层。
2. **安全边界总体清楚**：私钥不出设备；agent/管理 API/浏览器会话凭据分离；server 只存 token
   digest；Linux 写入有 preflight 与定向清理。
3. **直连升级两阶段顺序正确**：未验证 direct peer 空 AllowedIPs → WG 握手 → /32，失败回退
   hub（`apps/agent/src/agent/direct.rs`）。
4. **规划与 OS 执行分离 + netns 真内核测试**；ADR-015 full-tunnel 物理 pin（proto 32）已落。

## 3. 问题清单（按杠杆排序）

| 优先级 | 问题 | 说明 |
|---|---|---|
| P0 | 公网明文 HTTP 控制面 | Bearer/计划/心跳全暴露；任务通道=远程命令例外、更新仅 SHA-256 无独立签名 → 中间人可伪造任务/更新（远程执行面）。需 HTTPS 强制 + 发布签名。 |
| P0 | last-good 不覆盖「控制面离线+进程重启」 | tick 拉取失败直接 return（`agent/mod.rs` ~812-824），重启后隧道消失不会主动重放本地 last-good；401 撤权不恢复的红线已钉，需补持久化恢复边界+测试。 |
| P1 | server 全局锁与重复计划计算 | `MeshState` 全局 Mutex + persist 锁；`convergence::status()` 每 Active 设备重建计划。几十台内合理，更大需按 network 分片与计划缓存。 |
| P1 | agent 单体协调器 | `Agent` 数十字段，tick 内 plan/回执/心跳/直连/发布/SSH/任务/升级串行阻塞 HTTP；一轮故障可拖垮整周期，SCM 停止难取消在途请求。 |
| P1 | 数据面/发布/SSH 捆同一 plan/hash | SSH 地址来自动态心跳 → SSH-only 变化改全网 hash 触发内核重放；应拆子计划 hash。 |
| P1 | 打洞引擎弱 | 公网候选=「HTTP 心跳源 IP+本地监听端口」非真实 NAT 映射；STUN（netstab11 stun.rs/nat.rs）只作打洞价值判断不产候选；无打洞事务/双向 rendezvous。借鉴优先项：①hub 读回真实 WG endpoint；②带 TTL/取消/预算的 PunchSession；③统一打洞证据链。 |
| P2 | 单 hub=可用性与信任集中点 | 多 endpoint 仍是同一 WG 身份；中继时 hub 看到明文流量；独立多 relay 见 NET-STAB-02。 |

## 4. 与 EasyTier 的对照（修正版）

| 维度 | Meshlet | EasyTier |
|---|---|---|
| 控制模型 | 中心审批/修订/回执/审计 | 节点平等；Secure Mode 增管理节点/临时凭据/撤销 |
| 数据面 | 标准 WireGuard（kernel/nt/boringtun） | 自有组网栈多协议承载；WG 也可作传输 |
| NAT 穿透 | WG 直连尝试+中继回退；候选为推测值 | 事务 ID、双向 RPC、同时发包、socket 池、对称 NAT 端口预测 |
| 路由 | hub 路由+direct /32 | 分布式链路状态（OSPF 风格，`peer_ospf_route.rs`） |
| 治理 | **审批/修订/回执/回滚/审计更强** | 临时凭据+分组 ACL 已有，无中心配置证据链 |
| 许可 | Apache-2.0 | LGPL-3.0（借鉴设计可，搬码需评估义务） |

**借鉴边界**（详见 §6 路线）：抄方法不抄栈——不复制 OSPF/多跳路由、不全家桶协议、不自造
用户态 WG（hub 已能看到真实 WG 来源端点，是比 STUN 更便宜的候选源）、不引入可关闭加密。

## 5. 竞品定位与竞争力结论

| 产品 | 定位 | 中继解密 | 强项 | 相对短板 |
|---|---|---|---|---|
| Tailscale | 开箱即用零信任 mesh | 否（DERP 盲转） | 连通性/平台/SSO+ACL | 控制面闭源依赖其云 |
| NetBird | 自托管 WG 管理面 | 否（待复验） | 自托管+OIDC+多租户 | 变更闭环弱于 meshlet |
| ZeroTier | 自有协议虚拟二层 | 自有体系 | 大规模虚拟网络 | 非标准 WG，治理薄 |
| EasyTier | 去中心化多协议引擎 | Secure Mode 下可 E2EE | 多协议回退/打洞/无中心 | 治理与审计弱 |
| **Meshlet** | 可治理自托管 WG 控制系统 | **目前能（hub 解密）** | 修订/回执/回滚/审计、L4/L7 发布、SSH 分发 | 连通性/HA/多账号/平台成熟度落后 |

**结论：有可比性（定位成立），暂不具备通用组网工具竞争力。** 最接近对手是 NetBird；
可拉开差异的两块=变更闭环 + 服务发布。建议定位：**面向个人/小团队的自托管、可审计、
可回滚的 WireGuard 组网与内网服务发布工具**。同批已落的配套能力：代理 TUN 冲突检测告警
（d27b371，clash/sing-box/mihomo 识别+三级 findings）；共存策略面仍 deferred（见 todo-active）。

## 6. 目标架构（规划，未实现）

### 6.1 领域名词表（替代笼统的 hub）

| 名称 | 定义 | 不承担 |
|---|---|---|
| Account | 可登录主体，经 Membership 持有/管理多 Network | 不代表设备 |
| Network | 独立地址空间/成员/路由/策略/修订边界 | 不绑某台 VPS |
| Controller | 账号/准入/IPAM/策略/修订/回执/审计/拓扑 | **不转发流量，不需 NET_ADMIN** |
| Device/Agent | 终端主机+本地执行代理 | 不管账号 |
| Relay | 网络内 overlay 转发节点，独立身份/运行状态 | 不管账号/全网策略 |
| Connector | 某 Relay 的一组接入地址（协议+IP+端口） | 非 relay 身份 |
| Transport | Connector 的承载协议（WG-UDP/QUIC/WSS/TLS-443） | 不决定 VIP/路由 |
| Path | 实际选中的对端+Connector+Transport+质量态 | 非永久配置 |
| Gateway / ExitNode | 子网发布 / 0.0.0.0/0 出口 | 不因是 Relay 自动兼任 |

一台 VPS 可同跑 Controller+Relay+ExitNode，但代码/API 是三个对象。演进映射：
`hub_endpoint→relay_connectors`、`HubPlan→RelayPlan`、`hub_deployments→relay_deployments`；
**Controller 不再操作本机内核，Relay 走独立 relay-agent（拉计划/执行/回读/回执）**。

### 6.2 多协议回退做在 WireGuard 之下

```
虚拟 IP/路由/ACL/修订 → WireGuard 安全层 → Transport 适配层
   WG-UDP(首选) → QUIC(UDP 场景增强，非 UDP 全封兜底) → WSS/TLS-443(最终兜底)
```

本地适配器形态：`内核 WG → 本地 UDP 适配器 → WSS/TLS/QUIC → 对端适配器 → 对端 WG`；
协议切换只改 Path，设备身份与 VIP 不变；TCP 承载防 TCP-over-TCP 误判为优路径。
首条闭环：WG-UDP → UDP 不可用/持续劣化 → WSS/TLS-443 → UDP 恢复连续确认回切。

### 6.3 多 Relay 拆三种能力（不混谈）

负载分担（先做）/ 故障切换（sticky home relay：粘性分配、VIP 不随 relay 变、备份先握手
再接管、原主恢复不抢回、P2P 直连优先）/ 多路径聚合（暂不做）。跨 relay 需 backbone 全互联
计划（Controller 计算，不上 OSPF）。Relay 进程身份与每网络 WG 身份分开。

### 6.4 RBAC 与注册策略（目标设计）

- **实例级**：Instance Owner（注册开关/认证策略/任命 Admin/所有权转让；Admin 不能任命
  Admin 也不能改注册策略）/ Instance Admin（建账号/建网络指定 Owner/Relay 注册/运维，
  不天然获得所有网络业务数据）/ 普通 Account。
- **网络级**：Network Owner / Network Admin（审批/路由/发布/Relay 分配/修订回滚）/
  Network Viewer。新账号默认无任何网络权限。
- **注册**：`mode = closed | invite | open`（open 可配审批）；首个管理员初始化后默认 closed。
  管理员建账号走一次性激活链接或随机密码+must_change_password；邀请一次性/限时/可撤销/
  角色不越邀请者。
- **三注册分离**：账号注册（Owner/Admin）/ 设备入网（Network Admin，invite token+审批）/
  Relay 注册（Instance Admin 注册+Network Owner 授权）。四种凭据（Device/Relay/Session/
  管理 API token）互不继承。
- **防锁死**：首账号=Owner 且窗口永久关闭；最后 Owner 不可停用降级；停用账号即时撤销
  Session/API token 但不动设备/隧道；网络唯一 Owner 停用前须先转让；权限判定在 server
  extractor/service 层，前端隐藏不算控制。

### 6.5 外部身份源（OIDC/LDAP）

统一 Identity Provider 接入：只认证，授权仍归内部（Account/RoleGrant 带来源）。
外部身份键：OIDC=`issuer+sub`、LDAP=`entryUUID/objectGUID`（邮箱只作辅助，禁自动绑定防接管）。
OIDC 只做 Authorization Code + PKCE（校验 state/nonce/issuer/aud/签名/JWKS 轮换）；
LDAP 走服务账号 bind→搜用户→用户密码 bind 验证→读组，强制 LDAPS/StartTLS，密码不落盘。
外部开通策略独立于注册策略（disabled/invite/pending/allowed）；组映射显式配置、可撤、
不突破「最后 Owner」与映射者权限；**必须保留本地 Instance Owner 救援账号（强密码+TOTP）**；
外部失败不降级本地登录。账号生命周期同步（SCIM/定时目录同步）后置。

## 7. 建议路线

1. **安全与正确性先行**：非 loopback HTTP 拒绝/强告警 + 部署 HTTPS；升级独立发布签名；
   last-good 离线重启恢复 + 401 不恢复的持久化边界与测试。
2. **结构性减压**：server 按 network 分片锁与计划缓存；agent 可取消异步控制面+唯一数据面
   writer；拆子计划 hash。
3. **P2P 最小闭环**：hub 读回真实 WG endpoint、PunchSession（TTL/取消/预算）、统一打洞证据；
   cone NAT 先做，对称 NAT 继续走中继。
4. **ADR 三件套先于代码**：ADR-016 Account/RBAC/注册策略；ADR-017 外部身份源/SSO；
   Controller-Relay 分离 + Relay 池 + Transport 回退的领域 ADR（重审 ADR-001/002/009）。
   多账号落地前需先把 MeshState 写路径收敛为 network-scoped mutation。
5. **EasyTier 定位=共存/备用路径**（与 ADR-014 mutual-backup 一致），非替换目标。
