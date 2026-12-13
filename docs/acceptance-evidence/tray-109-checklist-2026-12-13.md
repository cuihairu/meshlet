# #109 托盘实机验收：部署步骤与肉眼验收清单（2026-12-13）

背景：#109 代码层已全部完成（单实例延迟投递修复、托盘 48 项测试通过、修复版已部署到
安装路径并从该路径驻留启动），CLI 层对端读取已有定向回归覆盖。剩余项被本机工具 shell
环境挡住（WebView2 browser 子进程无法启动、schtasks 被安全黑名单拦截），**必须由你在
自己的桌面会话肉眼确认**。本文给出部署步骤与逐项验收清单。

关联构建：`1e7ae58`（批次 4 COM 面）、`83888a0`（dependabot gix 清零）。

## 一、部署步骤（管理员 PowerShell）

1. **获取并安装最新构建**（任选其一）：
   - 官方渠道：`iwr https://raw.githubusercontent.com/cuihairu/meshlet/main/scripts/install.ps1 -OutFile install.ps1; .\install.ps1`
   - 本地构建：`cargo build --release` 后用 `scripts/package-windows-zip.ps1` 打包，再运行 `.\install.ps1 -Version dev`
   - install.ps1 会自动停止已装的 meshlet-tray / meshlet-tray-host 进程、替换文件并重启
     托盘（无需手动 stop；服务模式除外，见下）。
2. **安装目录核对**（per-user，无需提权）：`%LOCALAPPDATA%\meshlet\` 应含
   `meshlet-agent.exe`、`meshlet-cli.exe`、`meshlet-tray.exe`、`wireguard.dll`、
   `WebView2Loader.dll`、`agent.toml`、`state\`。
3. **wireguard.dll 就位**（NT 数据面必需）：
   `Test-Path "$env:LOCALAPPDATA\meshlet\wireguard.dll"` 应为 `True`。
4. **服务模式机器**（存在 `MeshletAgent` 服务时，SCM 拥有 agent，install.ps1 只删
   HKCU Run 的 agent 项、不会重启服务）——需要管理员窗口手动换血：
   ```powershell
   sc.exe stop MeshletAgent
   # 等服务停稳后，用 install.ps1 覆盖文件（或手动复制）
   sc.exe start MeshletAgent
   sc.exe query MeshletAgent   # 应为 RUNNING
   ```
   服务本体由 `scripts/install-agent-service.ps1`（LocalSystem）安装。
5. **netcheck IPC 复跑**（验证采集→分类→落库链路）：
   `& "$env:LOCALAPPDATA\meshlet\meshlet-cli.exe" agent netcheck`
   成功时输出体检结论；台账在 `%LOCALAPPDATA%\meshlet\state\netcheck.sqlite3`。
6. **重启后复检**：重启机器 → 确认 agent 自启（服务 RUNNING 或 Run 项拉起）、
   overlay 路由仍在（`route print` 里能看到 mesh 网段/对端 /32 路由）、托盘图标
   自动出现。

## 二、肉眼验收清单（在自己的登录会话逐项打勾）

### A. 托盘窗口与图标
- [ ] 登录后任务栏出现 Meshlet 图标（可能收在「显示隐藏的图标」溢出区）。
- [ ] 悬停 tooltip 显示：设备名 + 虚拟 IP + 在线状态。
- [ ] 右键菜单五项齐全：状态首行（禁用态）/ 直连节点 / 连接节点… / 打开面板 / 退出。
- [ ] **打开面板**：WebView2 窗口正常创建并渲染（本次修复的核心验收点）。
- [ ] **连开两次**：快速点两次「打开面板」，第二次应聚焦已有窗口，不报错、不双开、
      不无响应（单实例延迟投递修复）。
- [ ] 关闭面板窗口后可再次打开；「退出」后图标消失，重新启动图标恢复。

### B. 对端读取（batch 2 起走 wireguard-nt，不再 spawn wg.exe）
- [ ] 面板「对端/直连」页能看到 peers 的 last_handshake / rx / tx，数值随流量刷新
      （不是全 0 / `-`）。
- [ ] 与 `meshlet-cli.exe` 的对端读取结果一致（同一隧道、同一批 peer）。
- [ ] 若装有官方 WireGuard GUI：打开同一 tunnel，peers 与面板一致（交叉验证）。

### C. 系统集成与重启保持
- [ ] 开机自启动后 agent + 托盘自动恢复（服务模式看服务，Run 模式看登录自启）。
- [ ] 重启后 overlay 路由仍在（对照第 6 步）。
- [ ] 在线状态正常（控制通道 + 数据面与服务端期望一致），有真实流量时握手时间刷新。

## 三、已由自动化覆盖、无需肉眼的部分

- 托盘 48 项单测、CLI 对端读取定向回归（#111）。
- 本会话门禁：`cargo fmt` / workspace `clippy -D warnings` / agent 319 项 + server
  全量测试全绿；批次 4 五个面与 dependabot 修复均已提交推送（`1e7ae58`、`83888a0`）。
- 历史真机证据：`docs/acceptance-evidence/tray-real-machine.md`（图标三态/tooltip/
  菜单五项，openclaw + imac 双机）、`tray-single-instance-2026-11-19.md`。

## 四、验收记录（执行后回填）

| 日期 | 机器 | 构建号 | A 托盘 | B 对端 | C 集成 | 备注 |
|---|---|---|---|---|---|---|
| 2026-12-13 | （待填） | `83888a0` | ☐ | ☐ | ☐ | |
