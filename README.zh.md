> [English](README.md) | **中文**

<p align="center"><img src="logo-copper.svg" width="64" height="64"></p>

<h1 align="center">meshlet</h1>

<p align="center"><a href="https://github.com/cuihairu/meshlet/releases"><img alt="Status" src="https://img.shields.io/badge/status-in%20development-orange"></a> <a href="https://github.com/cuihairu/meshlet/actions/workflows/ci.yml"><img src="https://github.com/cuihairu/meshlet/actions/workflows/ci.yml/badge.svg" alt="Tests"></a> <a href="https://github.com/cuihairu/meshlet/actions/workflows/docs.yml"><img src="https://github.com/cuihairu/meshlet/actions/workflows/docs.yml/badge.svg" alt="Docs deploy"></a> <a href="https://cuihairu.github.io/meshlet/zh/"><img src="https://img.shields.io/badge/docs-site-brightgreen" alt="Docs"></a> <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License"></a></p>

基于自有 VPS 的自托管私人虚拟网络 —— Rust + WireGuard。

## 产品定义

在一台拥有公网 IPv4 的 VPS 上部署 server，在 Linux / Windows 设备安装 agent，即可得到一个完全由自己管理的私人虚拟网络：

- 设备间稳定的 Overlay IPv4 地址，经 VPS 中继
- 访问网关设备背后的异地局域网
- 用 Alias 前缀解决重叠网段（例如两个 `192.168.1.0/24`）
- Web 控制台管理网络、设备、路由、拓扑、诊断与审计
- hub 中继始终兜底；同 LAN 与打洞直连作为路径升级（见[设计说明](docs/design/linux-disconnect-and-join-codes-2026-12-03.md)）

第一版不做：公共中继网络、二层桥接、全局出口 VPN。

### 如何加入网络

1. 在控制台创建网络并签发**自举码**（第一个网络使用 UDP `51820`，后续依次递增）。
2. 用该自举码安装 agent，设备以 **Pending** 状态出现。
3. 在控制台批准设备，并应用该网络当前的配置修订。
4. agent 拉取计划、与内核状态对账、应用隧道/路由并回报回执；此后由心跳维持在线状态。

注册时签发的 **agent token** 用于后续拉计划与心跳；**API Token** 是管理 API 的独立凭证。详见[安装指南](docs/guide/install.md)。

## 快速开始

每日构建在北京时间 **03:17** 触发，通过检查与 Linux 内核数据面测试后发布滚动 [nightly 预发布版本](https://github.com/cuihairu/meshlet/releases/tag/nightly)。产物含 Linux x86_64 / ARM64 静态包、按组件拆分的 `deb`/`rpm`、OpenWrt `.ipk`、Windows zip 与安装脚本。`nightly` 是单一可变 tag，每次成功构建覆盖；目前没有带日期的 release。

**在 VPS 安装服务端：**

```bash
curl -fsSL https://github.com/cuihairu/meshlet/releases/download/nightly/install.sh | sudo bash -s -- server
```

脚本安装依赖、校验 SHA-256、创建服务账户与本地 WireGuard 密钥并启用服务。控制台默认只监听 `127.0.0.1:8080`，远程 VPS 可先 SSH 转发：

```bash
ssh -L 8080:127.0.0.1:8080 user@你的VPS
```

打开 `http://127.0.0.1:8080`，创建管理员、网络与自举码。在 VPS 防火墙放行该网络的 UDP 端口。公网管理入口请加 HTTPS 反代。

**在 Linux 设备安装 agent：**

```bash
curl -fsSL https://github.com/cuihairu/meshlet/releases/download/nightly/install.sh | sudo bash -s -- agent \
  --server-url 'https://meshlet.example.com' \
  --hub-endpoint '你的VPS公网IP:51820' \
  --bootstrap-token '控制台生成的自举码' \
  --name 'home-linux'
```

然后在控制台批准设备并应用当前修订。重复执行同一角色命令即为升级——TOML、私钥、设备凭据与数据库保留。

全新安装会把发布渠道写入 `agent.toml` 的 `[upgrade]`：`nightly`（或其他 dev 标签）跟进每日 `dev` 渠道，其他标签跟进 `stable`。自动检查每小时读取 hub 的 `/api/v1/release-index`，并按构建内嵌的提交日期比较——即使两个每日构建的包版本相同也能分出新旧；stable 节点永远不会收到 dev 构建，反之亦然。已有安装保留原配置，如需启用请在 `agent.toml` 中设置 `enabled = true`、`channel = "dev"`（或 `"stable"`）和 `index_url = "https://<hub>/api/v1/release-index"`；`meshlet update` 可查看最近一次检查结果。`--no-start` 可只安装不启动。

```bash
systemctl status meshlet-server   # 设备端改为 meshlet-agent
journalctl -u meshlet-server -n 100 --no-pager
cat /usr/local/share/meshlet/server-build-info
```

## 其他安装方式

**Linux 包（deb / rpm）** —— nightly 按组件发布两种架构的包：`meshlet-server`（二进制、systemd 单元、控制台、示例配置）、`meshlet-agent`（二进制、单元、配置）、`meshlet-cli`。包会创建服务账户与状态目录，但刻意不生成活动配置：复制 `/etc/meshlet/*.toml.example` 填好、生成密钥（服务端 `wg genkey > /etc/meshlet/hub.key`），再 `sudo systemctl enable --now meshlet-server`（或 `meshlet-agent`）。引导式首次安装请用上面的 `install.sh`。

```bash
# Debian / Ubuntu（ARM 平台把 amd64 换成 arm64）
curl -fLO https://github.com/cuihairu/meshlet/releases/download/nightly/meshlet-server_0.0.0.nightly_amd64.deb
curl -fLO https://github.com/cuihairu/meshlet/releases/download/nightly/meshlet-agent_0.0.0.nightly_amd64.deb
sudo apt install ./meshlet-server_0.0.0.nightly_amd64.deb ./meshlet-agent_0.0.0.nightly_amd64.deb

# Fedora / RHEL（ARM 平台把 x86_64 换成 aarch64）
sudo dnf install https://github.com/cuihairu/meshlet/releases/download/nightly/meshlet-server-0.0.0.nightly-1.x86_64.rpm
sudo dnf install https://github.com/cuihairu/meshlet/releases/download/nightly/meshlet-agent-0.0.0.nightly-1.x86_64.rpm
```

**OpenWrt / iStoreOS（opkg）** —— 每个架构三个 `.ipk`：musl 静态二进制 + procd init + UCI 配置、LuCI 应用、iStore 元数据（装它会连带拉齐前两个）。UCI（`/etc/config/meshlet`）是唯一配置源，server 与 agent 两个角色默认关闭；hub 数据面另需 `kmod-wireguard` 与 `wg` 工具（iStoreOS 自带）。

```bash
opkg install meshlet-nightly-openwrt-x86_64.ipk        # 或 -aarch64
opkg install meshlet-nightly-openwrt-luci-app.ipk
opkg install meshlet-nightly-openwrt-app-meta.ipk      # 可选；连带装齐
```

LuCI 位于 **服务 → Meshlet 组网**，是运维面（服务状态、设备在线计数、日志摘录）；设备批准、revision 与拓扑仍在 server 的 web 控制台。默认 `127.0.0.1:8080` 只绑回环，请改成 LAN 可达的 bind 或加反代。

**Windows** —— nightly 发布 agent+CLI+托盘 zip（`meshlet-nightly-windows-x86_64.zip`）、MSI 与 `install.ps1`。PowerShell 安装（无需管理员，agent 运行在用户会话）：

```powershell
Invoke-RestMethod https://github.com/cuihairu/meshlet/releases/download/nightly/install.ps1 -OutFile install.ps1
pwsh -File .\install.ps1 -ServerUrl 'https://meshlet.example.com' -HubEndpoint '203.0.113.10:51820' -BootstrapToken '控制台里的TOKEN' -DeviceName 'home-windows'
```

脚本校验 SHA-256，把 `meshlet-agent.exe`、`meshlet-cli.exe` 与 Tauri 托盘 `meshlet-tray.exe` 装进 `%LOCALAPPDATA%\meshlet`（含 WireGuardNT 运行时 `wireguard.dll`），加入用户 PATH，并注册按用户的登录自启。CLI 同时复制一份为 `meshlet.exe`，因此文档里的 `meshlet info` / `meshlet peers` 可以直接在 PowerShell 运行。重复执行即升级，`agent.toml` 与凭据保留；`-NoStartTray` 可跳过托盘立即启动但保留自启项。Windows 数据面按 ADR-008 接线（tunnel-only v1）。

**共享 underlay 上的直连** —— 直连是 hub 中继之上的路径升级，默认开启，但必须有可达的直连面：

- 同一个二层网段：所有节点开启 LAN 邻居发现，并配置相同的 PSK 对 beacon 做 HMAC 认证：
  ```toml
  [dataplane.direct_connect]
  enabled = true
  lan_discovery = true
  lan_discovery_psk = "同一二层网段所有节点共用"
  ```
- 不同二层网段但共用第三方 underlay（例如两台机器都加入 ZeroTier `10.147.19.0/24`）：LAN 广播无法跨网段，必须两端显式信任该网段：
  ```toml
  [dataplane.direct_connect]
  enabled = true
  trusted_underlays = ["10.147.19.0/24"]
  ```

改完配置后重启两端 agent。没有可用直连面时，agent 只会上报公网候选，跨 NAT 无法 hairpin，对端就会在 `direct_pending` 与 hub 中继之间反复切换；RTT / 最近握手是直连链路的读数，直连未建立时自然为空。两端公网 IP 相同时，服务端会抑制该公网候选（同 NAT 抑制）。

从源码构建请用原生 Windows Rust 工具链（Linux 交叉只有 check/clippy 级），在管理员终端运行：

```powershell
git clone https://github.com/cuihairu/meshlet.git
cd meshlet
cargo build --release --bin meshlet-agent
meshlet-agent.exe C:\ProgramData\meshlet\agent.toml
```

配置键名见[安装指南](docs/guide/install.md)，真机结果见[验收证据](docs/acceptance-evidence/)。

## 组件

| 组件 | 职责 |
| --- | --- |
| `apps/server` | 控制面 + Web 控制台（网络、设备、路由、诊断、审计、备份） |
| `apps/agent` | 设备 agent：拉计划 → 对账 → 应用隧道/路由 → 心跳；同时提供本地 IPC socket |
| `apps/tray-app` | Tauri 托盘 + 本地面板，经本地 IPC socket 读取 agent 状态，失败回退文件 |
| `apps/cli` | 独立命令行客户端 |
| `crates/meshlet-network` | Linux / Windows 数据面后端与写入前预检 |
| `crates/meshlet-local-ipc` | agent ↔ 托盘的本地传输 |

## 文档

| 文档 | 内容 |
| --- | --- |
| [安装指南](docs/guide/install.md) | 配置、反代、升级与排障 |
| [控制台功能盘点](docs/design/console-function-inventory-2026-12-03.md) | 控制台页面、Dashboard 重设计与像素对齐 |
| [Linux 断网与入网码](docs/design/linux-disconnect-and-join-codes-2026-12-03.md) | 断网根因、入网凭证设计、三机实测记录 |
| [本地看板重设计](docs/design/local-panel-redesign-2026-12-03.md) | 托盘面板设计与 socket 传输 |
| [架构概览](docs/analysis/architecture.md) | 模块与数据流 |
| [架构与 TODO 审查](docs/analysis/architecture-review-2026-10-17.md) | 已核实缺口与建议优先级 |
| [个人组网功能对比](docs/analysis/personal-networking-comparison.md) | 与 ZeroTier、Tailscale 的 61 项能力对比及来源 |
| [验收证据](docs/acceptance-evidence/) | 真机与 netns 测试记录 |
| [TODO](todo.md) | 落地条目，带期次与验收标准 |

完整文档站：<https://cuihairu.github.io/meshlet/zh/> · [Logo 配色预览](https://cuihairu.github.io/meshlet/design/logo-preview.html)

## 状态

控制面与 WireGuard 数据面均已实现：网络、邀请、设备加入、LAN 路由、Alias 映射、诊断、备份恢复、会话认证、CSRF、API Token、审计与在线状态。配置修订状态机保证 DB 写入在应用前不声称已生效。agent 路径由 workspace 测试套件覆盖，含驱动真实内核 WireGuard 与真实 iptables 的特权 netns 测试。

Windows 隧道生命周期、安装包与端到端 apply 走查已完成真机验收（2026-11-12/13）；现行 Tauri 托盘已取代退役的只读 `tray-host`，其真机验收仍待做。长时间浸泡与空 VPS 走查保持开放。当前清单见 [TODO](todo.md) 与[验收证据](docs/acceptance-evidence/)——本地测试不替代真实部署验收。

### 本地测试口径

CI 与本地开发按改动面分流——改一行文档不该全量编译。

1. **文档改动**（`*.md`、`docs/**`、图片）：不编译，主 CI 的 `paths-ignore` 已跳过。
2. **代码改动**：只跑改动子集，例如 `cargo test -p <改动的 crate>`。
3. **全量**（`cargo test --workspace`）：仅 Cargo.toml / Cargo.lock / 控制台 lockfile 改动、`.github/**`、Docker/Compose 配置与发布前。

## 许可证

[Apache-2.0](LICENSE)

---

[English](README.md)
