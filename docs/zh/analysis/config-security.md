# 配置状态机、身份认证与安全

> 来源：[ChatGPT 存档 §10、§11、§16、§18](/zh/review/chatgpt-2026-10-13#_10-配置状态机与事务应用)。外部意见，全部【待核】。

## 配置状态机（§10）

【待核】为什么需要（[存档 §10.1](/zh/review/chatgpt-2026-10-13#_10-1-为什么需要状态机)）：
配置变更至少三步——更新期望配置 → 验证并生成新版本 → 应用到实际网络。**数据库写入成功 ≠ WireGuard/路由/NAT 已生效**。

【待核】状态流转（[存档 §5.8](/zh/review/chatgpt-2026-10-13#_5-8-config-revision)、
[§10.2](/zh/review/chatgpt-2026-10-13#_10-2-推荐流程)）：

```text
pending → applying → applied
                    ↘ failed → rollback_pending → rolled_back
```

【待核】应用策略（[存档 §10.3](/zh/review/chatgpt-2026-10-13#_10-3-应用策略)）：

配置应用必须**幂等**，重复执行同一版本不得破坏网络；失败保留明确错误信息，可恢复失败尝试回滚或重新协调；不能确认是否成功时进入明确的未知/失败状态；**不得通过简单删除所有系统路由来回滚**；
所有修改限定在 Meshlet 自己管理的网络对象内。

【待核】并发（[存档 §10.4](/zh/review/chatgpt-2026-10-13#_10-4-并发修改)）：同一 Network 的修改必须有版本顺序，避免交叉修改 Peer/路由/NAT；可用数据库版本号、
乐观并发或网络级互斥——实现方式自定，但**不能不处理并发**。

## 身份、认证与授权（§11）

【待核】两类身份必须分开（[存档 §11.1](/zh/review/chatgpt-2026-10-13#_11-1-两类身份必须分开)）：控制台身份（管理用户）≠ 设备身份（Overlay 成员）。
设备不能因持有有效 WireGuard 密钥就自动获得管理 API 权限。

【待核】设备加入流程（[存档 §11.2](/zh/review/chatgpt-2026-10-13#_11-2-设备加入流程)）：
管理员生成一次性邀请（目标 Network + 有效期 + 使用次数）→ 客户端用邀请发起加入 → 客户端本地生成密钥对 → 服务端验证邀请、建 Device、分配虚拟 IP、登记公钥、
更新 Peer → 客户端取配置建隧道。**私钥始终留在客户端**。

【待核】邀请安全（[存档 §11.3](/zh/review/chatgpt-2026-10-13#_11-3-邀请安全)）：安全随机 Token；数据库只存安全摘要；支持过期/撤销/一次性；不入日志；避免重复消费与并发竞态。

【待核】控制台安全（[存档 §11.4](/zh/review/chatgpt-2026-10-13#_11-4-控制台安全)）：所有管理 API 认证；敏感操作授权；成熟密码哈希；登录限流；Cookie 安全属性；CSRF 防护；
生产 HTTPS（或可信反代终止 TLS）；不硬编码默认管理员密码；管理 API 不无认证暴露公网；关键操作审计。

【待核】撤销设备（[存档 §11.5](/zh/review/chatgpt-2026-10-13#_11-5-撤销设备)）：
标记撤销 → 密钥失效 → 移除 VPS Peer → 移除其发布的路由 → 移除 Alias 网关关系 → 应用新版本 → 记录结果与失败原因。**无法确认生效时必须报告失败，不能只显示"已撤销"**。

## 安全边界（§16）

### SSH 别名分发与片段目录

Hub 可为网络内每台在线设备下发 SSH 主机别名，运维即可用 `ssh <别名>` 直接经 overlay 访问对端。

- Hub 侧：`[ssh_config]` TOML 段即显式开关，段缺失表示完全不下发；逐设备覆盖写在 `[ssh_config.overrides.<设备名>]` 下，键为可选的 `alias`、`user`、`port`。
- Agent 侧：`[ssh_config_sync]` 默认关闭。开启后（`enabled = true`）只写入 meshlet 自有片段 `~/.meshlet/ssh_config`，原子写、权限 `0600`。
  可选的 `manage_include = true` 会在 `~/.ssh/config` **首行**插入一行 `Include ~/.meshlet/ssh_config`（OpenSSH 按首次匹配生效，放在 `Host *` 之后的行不起作用），首次改动前把用户原文件备份一次。
  默认只动 agent 自身账户的 home；root 服务运行时用 `target_homes = ["/home/cui"]` 追加写入目标，每个 home 各自一份片段（`0600`、属主钉为该 home 属主）与各自的 Include 管理，单个 home 失败不阻塞其余。
- 别名解析三档且如实标注：hub 显式覆盖（`hub-config`）> 设备上报主机名（`hostname`）> meshlet 对端名（`peer-name`）。
- **地址选择优先同网段局域网地址。** 对端的 overlay VIP 总是可用，但它要经隧道——hub 中继，或需先建立的直连链路。当两端上报的 RFC1918 地址落在同一个 /24 时，别名改用对端的局域网地址，完全跳过隧道。每台主机都会记录选择原因（`address_source`：`lan` / `overlay`），否则「地址选错」和「地址正确但较慢」从外部无法区分。
  - 判断依据是各设备心跳里上报的地址（`DirectEndpointReport::lan_addrs`），不是按名字猜。
  - 设备**自身**的别名始终走 overlay：局域网地址在其他网段不可达，否则从别处执行 `ssh <本机别名>` 会静默失败。
  - 同网段有多个候选时按序选取，避免 plan hash 在轮次之间来回翻转。
  - 需重新生成对端的 plan 才生效；上报为空的对端（旧版 agent 或尚未心跳）继续使用 overlay。

**片段为何放在 `~/.meshlet/ssh_config`**（而非 `~/.ssh/` 或 `~/.config/`）：

1. **它是 agent 拥有的文件，不是用户配置。** 内容每轮由期望主机表整体重渲染，手改下一轮即被覆盖，文件头也写明不许手改。`~/.config/` 是 XDG 给**用户**配置的位置，把机器生成的文件放进去会暗示一种它并不具备的可编辑性。`~/.ssh/` 同理不合适：该目录里要么是用户自己的配置，要么是用户保管的密钥，检查 `~/.ssh` 的工具不应被迫判断哪些条目可以重写。
2. **用户的 `~/.ssh/config` 永不被重写。** agent 只在首行加一行 `Include`。能做到这一点正是因为生成的块放在独立文件里——不需要解析再序列化用户拥有的文件，注释、顺序与无关指令都不可能被破坏。
3. **三个平台同一种写法。** OpenSSH 在 Linux、macOS、Windows 上都会把 `~` 展开为当前用户 home，因此 `Include ~/.meshlet/ssh_config` 是一个无需引号、无需平台分支的字面量。若改成 Windows 的 `%LOCALAPPDATA%` 路径，home 含空格时（`C:\Users\First Last`）又会引入引号问题。

代价是 `~/.meshlet/` 不是 XDG 规定的位置，这是**有意接受**的：该文件属于应用私有状态，XDG 对这类内容的定位是 `$XDG_STATE_HOME`（`~/.local/state`）而非 `~/.config`；且单个 `~/.meshlet/` 比一条依赖环境变量的路径更好说明、更好推理。**若将来该片段变为用户可编辑，正确做法是迁到 `~/.config/meshlet/ssh_config`**——那属于所有权变更，而不是便利性调整。

Include 行与片段路径是同一份契约的两半，因此有测试（`fragment_path_and_include_line_agree`）把二者钉在一起：只改一边时 Include 会指向一个没人写入的文件，`ssh <别名>` 静默失效、任何地方都不报错。

**以服务方式运行时必须配置 `target_homes`**

推荐的主机形态是把 agent 装成服务（`MeshletAgent`，LocalSystem，`start=auto`），与 ZeroTier 的 `ZeroTierOneService` 同构。该模型把引擎与界面分开：服务负责路由、网卡与数据面，托盘仍作为用户进程运行（图标需要交互式会话）。

有一个后果容易被忽略：`target_homes` 为空表示“使用本进程账户的 home”。以用户会话运行时那是人的 home；以服务运行时那是 LocalSystem 的 home —— `%WINDIR%\system32\config\systemprofile`，片段会写到任何交互式 `ssh` 都不会读取的地方，而用户 config 里那行 `Include` 指向的文件永远不会有内容。表现为 SSH 别名静默无法解析，且任何一层都不报错。

因此服务托管的 agent 必须显式指定交互用户 home：

```toml
[ssh_config_sync]
enabled = true
manage_include = true
target_homes = ["C:/Users/<用户>"]
```

agent 会检测这种情况（解析到的 home 是系统 profile 时告警一次并点名 `target_homes`），而不是静默写入系统 profile。`scripts/migrate-to-service.ps1` 在转换主机后也会打印同样的提醒。

**存量主机迁移**：早期安装会同时留下多个启动器——`install.ps1` 写的 HKCU Run agent 项、开机/登录计划任务，部分主机还有服务。两个 agent 会争抢单实例锁与可执行文件，导致“实际在跑哪个构建”与“片段写进谁的 home”都不可预测。`scripts/migrate-to-service.ps1` 把主机收敛为仅服务一个启动器（移除多余任务与 HKCU Run 的 agent 项，保留托盘项）；同时 `install.ps1` 在检测到服务已存在时不再重建 agent 的 Run 项，避免升级把重复启动器又带回来。

【待核】信任模型（[存档 §16.1](/zh/review/chatgpt-2026-10-13#_16-1-信任模型)）：默认不信任未加入设备、已撤销设备、未授权用户、任意 CIDR、未验证配置、
公网管理请求、Agent 上报的任意路由/状态数据。

【待核】网络隔离（[存档 §16.2](/zh/review/chatgpt-2026-10-13#_16-2-网络隔离)）：Network 间默认隔离；设备访问符合成员关系与访问策略；
发布 LAN Route 需明确授权；Alias 不能绕过路由授权；LAN Gateway 不因网关身份获得跨 Network 权限；撤销后同步清除路由发布权限。

【待核】密钥管理（[存档 §16.3](/zh/review/chatgpt-2026-10-13#_16-3-密钥管理)）：私钥只在设备本地生成保存；不入日志、不回前端；服务端只管公钥与 Peer；
轮换有可验证完成状态；Agent 本地配置文件适当权限。

【待核】配置安全（[存档 §16.4](/zh/review/chatgpt-2026-10-13#_16-4-网络配置安全)）：Agent 不无条件执行服务端任意 Shell 命令；
用结构化配置对象（目标网段/路由动作/NAT 规则/接口配置/版本）+ 类型检查 + 授权检查 + 冲突检查。

【待核】审计日志（[存档 §16.5](/zh/review/chatgpt-2026-10-13#_16-5-审计日志)）：记录登录成败、Network 增删、设备增撤、密钥轮换、路由增删、Alias 增删改、配置应用失败、
敏感权限操作；**不记录明文密码、私钥、邀请 Token 等长期秘密**。

## 测试策略（§18）

【待核】单元测试重点（[存档 §18.1](/zh/review/chatgpt-2026-10-13#_18-1-单元测试)）：CIDR 解析验证、IP 分配、冲突检测、Alias 前缀映射、成员授权、配置版本生成、状态机、撤销流程、
错误码映射。

【待核】集成测试 12 项（[存档 §18.2](/zh/review/chatgpt-2026-10-13#_18-2-集成测试)）：建网分配地址；两客户端经 VPS 互访；
撤销后无法经有效 Peer 通信；LAN Route 发布后可访问远端 LAN；无返回路由时能识别/解释失败；SNAT 后 LAN 响应能返回；重叠 LAN 不同 Alias 可访问各自目标；Alias 冲突被拒绝；NAT 失败状态准确；
服务端重启恢复期望配置；客户端重启恢复隧道与路由；不同 Network 默认互不可达。

【待核】跨平台测试（[存档 §18.3](/zh/review/chatgpt-2026-10-13#_18-3-跨平台测试)）：Linux/Windows Agent 的路由与 WireGuard 管理；权限不足错误处理；配置失败清理；
本地路由冲突检测。

【待核】安全测试（[存档 §18.4](/zh/review/chatgpt-2026-10-13#_18-4-安全测试)）：未认证访问管理 API；越权访问其他 Network；过期邀请重用；撤销设备用旧配置；非法 CIDR 输入；
路由/Alias 冲突；重复请求与并发修改；日志敏感信息泄漏。
