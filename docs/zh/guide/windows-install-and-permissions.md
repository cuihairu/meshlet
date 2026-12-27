# Windows 安装与权限说明

> 适用范围：Windows 10/11 与 Windows Server 2016/2019/2022/2025（x86_64）。
> 本文是 Windows 端安装的**唯一口径**，与 `scripts/install.ps1` 及
> `apps/cli/wix/main.wxs` 保持一致。旧文档 `windows-agent-hosting.md` 中关于
> `%LOCALAPPDATA%\meshlet\state` 的路径描述已被本文取代。

## 1. 结论：Meshlet 在 Windows 上只支持 per-machine 安装

`MeshletAgent` 以 `LocalSystem` 运行，负责注册 Windows 服务、创建 WireGuardNT
内核适配器、应用全局路由/防火墙规则，并维护一份全机共享的节点身份（设备密钥、
注册凭据、本地 IPC 端点）。因此安装范围必须按**机器级能力**划分，而不是按
「要不要弹 UAC」或「想不想免提权」来选：

| 安装范围 | 目录 | 何时成立 | Meshlet |
|---|---|---|---|
| per-machine（机器级） | 二进制 `C:\Program Files\Meshlet`，数据 `C:\ProgramData\meshlet` | 需要 SCM 服务、内核适配器、全局网络配置、全机统一身份；安装需管理员，装完普通用户只读 | ✅ 唯一支持 |
| per-user（用户级） | `%LOCALAPPDATA%\meshlet` | 纯用户态、无服务无驱动、无内核网络能力；免提权，仅当前用户可用 | ❌ 不支持 |

把 Meshlet 装进 `%LOCALAPPDATA%` 会带来两个实质问题：

1. **本地提权风险**：`LocalSystem` 服务执行 `C:\Users\<user>\AppData\Local\meshlet\meshlet-agent.exe`
   并读取同目录的 `agent.toml` / `agent.key`。该用户对自己目录有写权限，可替换
   可执行文件、私钥或凭据，由 SYSTEM 权限执行。
2. **多用户身份分裂**：节点身份落在某个用户的 profile 下，换一个 Windows 账户登录，
   tray 解析到另一个 `state_dir`，IPC 连不上同一 agent；多个用户甚至会各自生成一份
   `state\` 假目录，看起来像「数据为空」。

如果将来产品要提供「为我安装 / 为所有用户安装」的选择，per-user 选项必须明确降级为
**不注册服务、不创建 WireGuardNT 适配器、只做 Hub 中继的受限客户端**，并在 UI 上说明
能力差异；不能让两种安装共用同一套「全功能」承诺。

## 2. 目录与 ACL

安装器通过 well-known SID 设置权限，避免本地化系统组名差异：

| 路径 | Administrators | SYSTEM | Users | 说明 |
|---|---|---|---|---|
| `C:\Program Files\Meshlet` | 完全控制 | 完全控制 | 读取和执行 | 二进制目录，防止普通用户替换 exe/DLL |
| `C:\ProgramData\meshlet` | 完全控制 | 完全控制 | 读取和执行 | `agent.toml` 在此，普通用户可读不可写 |
| `C:\ProgramData\meshlet\agent.key` | 完全控制 | 完全控制 | **无权限** | WireGuard 私钥，禁止继承、单独收紧 |
| `C:\ProgramData\meshlet\state` | 完全控制 | 完全控制 | 修改 | tray 偏好/日志与本地 IPC 客户端访问 |

`agent.toml` 当前同时包含 `server_url`、`device_name` 与设备凭据，因此只对
Administrators/SYSTEM 开放写权限、对 Users 开放读权限。tray 设置页保存 agent 配置
需要管理员权限（以提权方式运行 tray，或由管理员修改后重启 tray）；后续会把配置写入
收敛为经本地 IPC 由 LocalSystem agent 代写，彻底消除直接写文件的需求。

目录内容：

- `C:\Program Files\Meshlet`：
  `meshlet-agent.exe`、`meshlet-cli.exe`、`meshlet.exe`（CLI 别名）、
  `meshlet-tray.exe`、`wireguard.dll`（WireGuardNT SDK 1.1）、
  `wireguard-nt-LICENSE.txt`；仅当 tray 二进制动态导入时才带 `WebView2Loader.dll`
  （msvc 构建静态链接，不需要该 DLL）。
- `C:\ProgramData\meshlet`：`agent.toml`、`agent.key`、`state\`
  （local-agent handoff、named pipe、日志、tray 语言与设置文件）。

## 3. 安装方式

两种方式安装到**完全相同**的二进制目录（`C:\Program Files\Meshlet`）与配置入口
（`C:\ProgramData\meshlet\agent.toml`），不要混用；服务注册见下文。

### 3.1 MSI 安装包（`meshlet-nightly-windows-x86_64.msi`）

- `perMachine` 安装，双击即从 UAC 提权，安装到 `C:\Program Files\Meshlet`；
- 带 Meshlet 自定义安装界面（品牌 banner/dialog 与图标，由
  `scripts/gen-msi-brand-assets.py` 生成）；
- 创建 `C:\ProgramData\meshlet` 与 `C:\ProgramData\meshlet\state` 并设置 ACL
  （Admin/SYSTEM 完全控制，Users 对前者只读、对 `state` 可写）；
- 创建开始菜单快捷方式（Meshlet CLI / Meshlet Tray / Meshlet Documentation /
  Uninstall Meshlet）；
- 随包安装文档到 `C:\Program Files\Meshlet\docs\`：
  `windows-install-and-permissions.html`（双击浏览器可读，开始菜单快捷方式指向它）、
  `windows-install-and-permissions.md`（本文源码）、`README.zh.md`、`LICENSE`；
- **安装末尾自动生成配置**：MSI 复制文件后以提权的延迟动作调用
  `meshlet-agent.exe --init-config`（由 agent 代码生成 TOML，安装器不手写），
  首次安装生成 `C:\ProgramData\meshlet\agent.toml` 的待引导骨架（默认
  `server_url = "https://meshlet.cuihairu.site"`、`channel = "dev"`），
  升级/修复安装幂等并保留已有配置。

一次性完成引导可在安装时通过公开属性传参（注意：令牌会出现在 `msiexec`
命令行与安装日志中，仅建议在受控终端使用）：

```powershell
msiexec /i meshlet-nightly-windows-x86_64.msi /qn `
  MESHLET_SERVER_URL=https://meshlet.example.com `
  MESHLET_CHANNEL=dev `
  MESHLET_HUB_ENDPOINT=203.0.113.10:51820 `
  MESHLET_BOOTSTRAP_TOKEN=<TOKEN> MESHLET_DEVICE_NAME=home-windows
```

可用属性：`MESHLET_SERVER_URL`、`MESHLET_CHANNEL`、`MESHLET_HUB_ENDPOINT`、
`MESHLET_BOOTSTRAP_TOKEN`、`MESHLET_DEVICE_TOKEN`、`MESHLET_DEVICE_NAME`。

### 设备注册与重装恢复

请先更新服务端和控制台，确认数据库已执行迁移 027 和 028。只有一个启用的网络时，
服务端自动选择该网络。多个网络时，管理员需要在服务端设置环境变量
`MESHLET_AUTO_REGISTER_NETWORK` 指定目标网络 ID。

1. 安装完成时保留默认勾选并允许管理员提权。静默安装由 MSI 直接启动服务。
2. 没有凭据时，Windows 服务自动生成密钥，使用计算机名向默认控制中心提交申请。
   Hub 默认使用控制中心主机名和端口 51820，部署地址不同时可指定 `MESHLET_HUB_ENDPOINT`。
3. 在托盘设置查看申请状态。管理员在控制台核对申请 ID、设备名和公钥后批准。
   审批前本机服务仍可用，设备无法加入网络。批准后服务自动保存凭据并继续启动。
4. 网络中断或重启会复用已保存的申请信息。被拒绝的申请不会自动重新排队。
   保留机器配置和凭据的重装直接复用身份。凭据丢失时，匹配机器指纹的恢复申请
   需要管理员明确确认替换，保留原设备 ID 和 IP。仅名称相同不会自动接管设备。

**已有设备升级**时，保留 MSI 完成页的迁移勾选并允许管理员提权。完成迁移后，
脚本将服务设为自动启动并切换托盘。静默安装或跳过勾选时，在原用户的
管理员 PowerShell 中执行以下命令。切换服务会短暂中断连接。

```powershell
& "$env:ProgramFiles\Meshlet\install.ps1" -UseInstalledBinaries
```

此模式不下载 nightly。

卸载：控制面板「程序和功能」→ Meshlet → 卸载，或
`msiexec /x <ProductCode>`。卸载不会删除 `C:\ProgramData\meshlet` 中的配置与密钥，
需要彻底清理时由管理员手动删除。

### 3.2 一键安装脚本（`install.ps1`，推荐）

在**管理员 PowerShell** 中运行：

```powershell
# 全新安装，自动提交申请
.\install.ps1

# 可选，使用注册码引导
.\install.ps1 -ServerUrl https://meshlet.cuihairu.site `
              -HubEndpoint 203.0.113.10:51820 `
              -BootstrapToken <TOKEN> -DeviceName home-windows

# 升级：只刷新二进制，保留 agent.toml / agent.key / state
.\install.ps1
```

参数：`-ServerUrl`（默认 `https://meshlet.cuihairu.site`）、`-HubEndpoint`、
`-BootstrapToken`、`-DeviceName`（以上三项仅全新安装必填）、`-Interface`（默认
`wg-meshlet`）、`-Version`（默认 `nightly`，含 `dev` 时发布渠道为 `dev`，否则
`stable`）、`-NoStart`、`-NoStartTray`。

离线/内网机器：先下载 `meshlet-nightly-windows-x86_64.zip` 与 `SHA256SUMS`，设置
`$env:MESHLET_INSTALL_ARCHIVE` 和 `$env:MESHLET_INSTALL_SHA256SUMS` 后再运行；脚本会
先校验 SHA-256 再解压。

脚本会自动完成：管理员权限检查 → 创建目录并设置 ACL → 下载/校验/替换二进制 →
由 agent 生成配置 → 更新机器级 PATH → 注册/修正 `MeshletAgent` 服务 →
设置 tray 自启动 → 收敛旧布局与遗留计划任务 → 启动服务与 tray。

## 4. 配置生成与密钥归属

配置**由 agent 代码生成与维护**，安装脚本只传启动参数，不手写 TOML：

```powershell
& 'C:\Program Files\Meshlet\meshlet-agent.exe' --init-config 'C:\ProgramData\meshlet\agent.toml' `
  --server-url 'https://meshlet.cuihairu.site' `
  --state-dir 'C:\ProgramData\meshlet\state' `
  --bootstrap-token '<TOKEN>' --device-name 'home-windows' `
  --hub-endpoint '203.0.113.10:51820' `
  --private-key-file 'C:\ProgramData\meshlet\agent.key' --channel dev
```

实现位于 `crates/meshlet-config/src/agent/init.rs` 与
`apps/agent/src/init_config.rs`：渲染后必过 `AgentConfig::from_toml` 自检，
幂等（已存在则保留），临时文件 + 原子 rename。WireGuard 私钥 `agent.key` 由 agent
首次启动时生成（`bootstrap.rs::register`），安装器仅在系统装有 `wg.exe` 时预生成；
私钥 ACL 仅允许 SYSTEM + Administrators。

若机器尚无设备身份，`install.ps1` 会识别 MSI 空配置，迁移旧用户的 `agent.toml`、
`agent.key` 和 `state\device_token`，通过 `--relocate-existing` 更新路径。旧目录保留以便回退。
脚本禁用 `MeshletTrayApp`、`MeshletAgentDeploy` 等旧启动任务，确认服务从 Program Files
启动后移除旧服务，并清理系统和当前用户 PATH 中的旧目录。MSI 即使静默安装也会将
新版 CLI 目录放在系统 PATH 首位。静默安装不会执行完成页的迁移操作。
关闭所有终端窗口后重新打开，执行 `where.exe meshlet-cli` 和 `meshlet-cli --version`
核对首个路径和构建号。

### 单独清理旧版

若旧版仍在运行、文件被占用，管理员可在新版脚本所在目录执行以下命令。

```powershell
.\install.ps1 -CleanupLegacyOnly
```

此命令会禁用已知旧启动项，停止当前用户旧目录中的 agent 和托盘进程，
将这些程序移到 `%LOCALAPPDATA%` 下带随机后缀的 `.bak` 文件中。
可以重复执行。它不会安装或启动新服务。若旧 agent 正在承载隧道，清理会中断连接。
请保留旧目录中的配置、密钥和 `state`，直到确认设备身份已迁移。
正常安装会自动执行同一清理步骤。若清理或新服务启动失败，脚本会尝试还原已移走的程序文件，
不会自动重新启用旧启动项或重启旧进程。

## 5. 服务与自启动

| 组件 | 托管方式 | 说明 |
|---|---|---|
| agent | SCM 服务 `MeshletAgent` | `LocalSystem`、`Automatic`、失败 5 秒重启；命令行为 `"C:\Program Files\Meshlet\meshlet-agent.exe" --service "C:\ProgramData\meshlet\agent.toml"` |
| tray | HKCU Run `meshlet` | 每个交互用户登录时从 Program Files 启动，通过 `C:\ProgramData\meshlet\state` 的本地 IPC 连接 agent；不作为服务运行 |

历史遗留的 `MeshletUpgrade`（msiexec 重装）、`meshlet-tray`、`MeshletTrayHost`
和 `MeshletTray` 计划任务会被安装器禁用，HKCU Run 中的 `meshlet-agent` 项会被删除，
避免第二个 agent 抢占单实例锁与 IPC。

## 6. Windows Server 前置条件

源码没有 Server 版本限制，WireGuardNT SDK 1.1 支持 Server 2016/2019/2022/2025。
唯一额外前置条件是 **WebView2 Evergreen Runtime**（Win11 才内置，Server 默认没有；
agent 服务不依赖它，只有 tray 界面依赖）：

```cmd
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" /v pv
```

若不存在，安装 `MicrosoftEdgeWebView2RuntimeInstallerX64.exe /silent /install`。

## 7. 验证与常见问题

安装后以管理员 PowerShell 验证：

```powershell
sc.exe query MeshletAgent
& 'C:\Program Files\Meshlet\meshlet-cli.exe' status
& 'C:\Program Files\Meshlet\meshlet-cli.exe' doctor
icacls 'C:\ProgramData\meshlet\agent.key'
```

| 现象 | 原因 | 处理 |
|---|---|---|
| `找不到 MeshletAgent 服务（Windows 错误 1060）` | 机器未注册服务，tray 的「拉起 agent」只会 StartService，不会建服务 | 以管理员运行 `install.ps1` 注册服务 |
| `系统错误 1（函数不正确）` | 服务 `binPath` 引号转义错误 | `install.ps1` 用 `Win32_Service.Change` 写入干净命令行 |
| `找不到 WebView2Loader.dll` | GNU 构建的 tray 动态导入该 DLL，但部署漏拷 | 安装器按导入表判断并复制到 Program Files |
| `cannot reach the local agent over IPC` | agent 未启动，或 tray/agent 的 `state_dir` 不一致 | 确认服务 Running，且双方都用 `C:\ProgramData\meshlet\state` |
| `agent 未运行 / 仅隧道（控制通道失效）` | 心跳失败或 Hub 版本不兼容 | 查 agent 日志中的 `heartbeat not delivered` 与 Hub 版本 |
| 设置页保存 agent 配置报访问被拒绝 | `agent.toml` 对普通用户只读（设计如此） | 以提权 tray 运行，或由管理员修改后重启 tray |
| Windows Server 上 tray 启动报 WebView 创建失败 | 缺 WebView2 Evergreen Runtime | 按 §6 安装运行时 |

数据面 applies 在 Windows 真机验收通过前仍被拒绝：agent 只完成注册、心跳与状态上报。
