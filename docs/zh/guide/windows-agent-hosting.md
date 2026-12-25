# Windows Agent 托管方式（唯一化决策）

> **2026-12-25 更新**：Windows 安装范围已统一为 per-machine
> （`C:\Program Files\Meshlet` + `C:\ProgramData\meshlet`），`%LOCALAPPDATA%` 布局
> 不再支持。目录、ACL、安装步骤与权限说明以
> [Windows 安装与权限](./windows-install-and-permissions.md) 为准；本文关于
> `%LOCALAPPDATA%\meshlet\state` 的示例路径已过时，仅保留 SCM 服务与 IPC ACL
> 的设计依据。

> 2026-12-03 审核沉淀（建议 #5）。目标：明确**唯一推荐**的 Windows agent 托管方式，
> 避免 HKCU Run / 计划任务 / SCM 服务三种方式并存互相打架；并给出 LocalSystem 下
> tray ↔ agent 本地 IPC 的 ACL 真机验收清单。

## 1. 唯一推荐方式：SCM 服务（`--service`）

对于"无人值守、开机即跑、崩溃自愈"的设备，**唯一推荐**把 agent 安装为真正的
Windows 服务（SCM 托管）：

```powershell
# 提权 PowerShell
.\scripts\install-agent-service.ps1
```

- 进程以 `LocalSystem` 运行，`start= auto`、失败自动重启，`sc start/stop/status` 可管。
- agent 用 `--service` 启动：`StartServiceCtrlDispatcherW` 必须是进程第一个动作，
  由 SCM（而非脚本）拉起；STOP 信号走优雅退出（释放单实例锁 + 关闭本地 IPC socket）。
- 生命周期由 SCM 拥有，与是否有人登录交互桌面无关。

## 2. 其余两种方式的状态（避免并存）

| 方式 | 脚本 | 状态 | 说明 |
| --- | --- | --- | --- |
| SCM 服务（`--service`） | `install-agent-service.ps1` | ✅ 唯一推荐（设备/服务器） | 本文件 §1 |
| HKCU Run 启动器 | `install.ps1` | ⚠️ 仅交互式桌面/开发机 | agent 随用户登录启动，注销即停；**不要与服务同时启用 agent 项** |
| S4U 开机任务 | `install-agent-boot-task.ps1` | ⚠️ 遗留/兼容 | SCM 服务出现前的方案，新部署不再推荐 |

**关键**：选定 SCM 服务后，必须删除 `install.ps1` 写入的 **agent** HKCU Run 值，
否则用户登录时会再起一个 agent，与服务的单实例锁/IPC 抢占（历史上出现过第二个
agent 覆盖 live handoff 的问题，已由 PID 隔离 + live-socket 拒绝修复，但仍应避免并存）。

- tray 的 HKCU Run 项（名称 `meshlet`）**保留**——tray 图标需要交互会话，不能作为服务；
  它通过本地 IPC socket 连接 SCM 服务下的 agent。

## 3. LocalSystem IPC 的 ACL 真机验收

SCM 服务以 `LocalSystem` 运行时，本地 IPC 端点（named pipe + handoff 文件）由
LocalSystem 创建。交互会话的 tray（普通用户）能否连上，取决于端点 ACL / state 目录
权限。**此项必须在真实 Windows 主机验收，当前开发沙箱无法执行**（`sc.exe` 被安全
策略拦截，且无 SCM/LocalSystem 环境）。

验收清单（在目标机器上按顺序执行）：

1. 确认服务在跑、状态 RUNNING：
   ```powershell
   sc.exe query MeshletAgent
   ```
2. 确认 agent 已发布 handoff：查看 `%LOCALAPPDATA%\meshlet\state\local-agent.json`
   是否存在且可读；若 agent 用 LocalSystem 的 state 目录（如
   `C:\Windows\System32\config\systemprofile\...`），交互用户默认不可达 —— 应通过
   配置为 agent 指定交互用户可读的共享 state 目录，或显式授权。
3. 启动 tray（用户会话），确认看板显示实时数据而非 "IPC unavailable"：
   ```powershell
   Test-Path "$env:LOCALAPPDATA\meshlet\state\local-agent.json"
   ```
4. 若连接被拒，为交互用户授予 state 目录读取 + named pipe 访问权限。示例（把
   `<USER>` 替换为实际用户；仅授予必要权限）：
   ```powershell
   $acl = Get-Acl "$env:LOCALAPPDATA\meshlet\state"
   $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
     "<USER>", "ReadAndExecute", "ContainerInherit,ObjectInherit", "None", "Allow")
   $acl.AddAccessRule($rule); Set-Acl "$env:LOCALAPPDATA\meshlet\state" $acl
   ```
   named pipe 的 ACL 由 `uds_windows` 创建的 socket 路径继承；验收时以 tray 能连上为准。
5. 断开 tray 再重连，确认 handoff 不被第二个 agent 覆盖（PID 隔离修复的回归点）。
6. `sc.exe stop MeshletAgent` 后确认 agent 优雅退出：`applied.json`/锁/socket 清理，
   再次 `start` 能恢复 —— 对应 runner 的 dataplane-off 保持 RUNNING 修复。

> 注意：以上 ACL 命令仅为最小授权示例。生产环境应遵循最小权限原则，由安全/运维
> 团队确认具体主体与权限，不要直接对全体用户放权。

## 4. 与其它文档的关系

- 服务安装/卸载脚本：`scripts/install-agent-service.ps1`（头部注释含完整用法与边界）。
- 遗留开机任务：`scripts/install-agent-boot-task.ps1`（不推荐新部署）。
- ADR-008：Windows v1 托管边界 —— 托管方式只改变进程生命周期，不改变数据面语义。
- 协议兼容矩阵：`docs/design/protocol-compatibility-matrix.md`（滚动升级约束）。
- 自更新自动重启闭环：`docs/design/self-update-closed-loop.md`（agent staging + 独立 updater
  完成停服/替换/拉起；SCM 模式下 updater 负责 `sc start`，不依赖 failure-recovery 重启）。
