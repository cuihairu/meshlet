# 本地看板重设计 + 本机 Socket 连接（2026-12-03）

## 结论

- 仓库里现在只保留一套 tray：`apps/tray-app` / `meshlet-tray.exe`。已退役的 `apps/tray-host` 源码、workspace 成员与 CI 任务全部删除；安装器里对旧 exe 的清退逻辑保留，用于升级时清理历史安装。
- tray 看板不再读文件 + 起 `wg.exe`，改为通过本机 socket 向 `meshlet-agent` 查询状态、节点、直连对端、诊断与配置。
- 状态弹窗和设置窗重做了信息架构、图标与新品牌标识；`dist/` 运行产物与源码重新同步（此前两者已漂移，用户实际看到的 `dist/index.html` 带着源码里已修复的「首次打开空白」问题）。

## 连接模型

```
meshlet-tray.exe  --local IPC-->  meshlet-agent  -->  WireGuard / 本机状态
```

- Unix：AF_UNIX socket `{state_dir}/local-agent.sock`，文件权限 0600。
- Windows：`uds_windows` 将同一 `UnixStream`/`UnixListener` API 映射为本地 named pipe；协议与调用方无需分支。
- 交接文件 `{state_dir}/local-agent.json`：`{ socket_path, pid, version }`，`.tmp → rename` 原子发布；服务停止时主动删除 socket 与交接文件，避免陈旧端点。
- 帧格式：4 字节大端长度 + JSON body，上限 4 MiB；协议版本不匹配直接报错。
- 请求只读：`ping / status / peers / direct_peers / diagnostics / config`；不传 token、不输出 `device_token`、`bootstrap_token`，不接受写命令或 shell。

### 为何仍保留文件兜底

agent 可能未启动、版本较旧或 socket 创建失败。此时命令回退到原有文件读取与 `wg.exe`，并由 `get_status` 返回 `source: "files"`；看板顶栏明确显示 `agent socket` 或 `本地文件`，不会把陈旧数据伪装成实时数据。

## 代码落点

| 位置 | 作用 |
|---|---|
| `crates/meshlet-local-ipc` | 传输中立协议、帧编解码、server/client、交接文件 |
| `apps/agent/src/local_ipc.rs` | agent 侧只读处理器；统一从诊断快照生成 peer 行 |
| `apps/agent/src/main.rs` | 在 dataplane 开关判断之前启动 IPC，持有生命周期 |
| `apps/tray-app/src-tauri/src/commands.rs` | 所有读命令先走 socket，失败再兜底；新增 `get_data_source` |
| `apps/tray-app/src-tauri/src/tray.rs` | 托盘摘要也走 socket，不再每 3 秒起 `wg.exe` |
| `apps/tray-app/src-tauri/src/state.rs` | `direct` 加入跳转白名单 |
| `apps/tray-app/{popup.html,index.html,dist/*}` | 重设计后的两个看板窗口 |

## 看板重设计

### 状态弹窗

- 品牌行：新 logo + `agent socket` 来源标记。
- 健康横幅：四档状态色 + 圆点 + 中英文状态名 + 相对更新时间 + 解释文案。
- 指标卡替代原来的键值列表：设备、Overlay IP、在线节点（含进度条）、隧道状态。
- 六个快捷入口带 SVG 图标，新增「直连」直达（此前 `direct` 不在白名单，点了会报 unknown zone）。
- 握手时间从 epoch 正确换算；旧实现把 epoch 当「N 秒前」字符串解析，会显示出巨大秒数。

### 设置窗

- 五个页签配语义图标；连接/直连/诊断/命令/常规分区更清晰。
- 顶栏同样显示数据来源；连接页复用诊断快照，不重复采集。
- 表格输出统一 `escapeHtml`，修掉 peers 区域直接拼 `innerHTML` 的注入面。
- 打开后每 5 秒刷新一次（此前只在初始化加载一次，和托盘/popup 的三秒时钟不一致）。
- 保留全部现有命令：配置保存、自启、动效、语言、日志目录、退出密码。

## 品牌标识

新标识“六边形汇聚”：保留原六边形轮廓，空心螺母孔改为三条链路汇聚到中心节点。铜色 `#C97B2E` + 深青 `#0F6E56`。

同步位置：`logo.svg`、`logo-copper.svg`、`logo-teal.svg`、`assets/icons/meshlet.svg`、`console/public/favicon.svg`、控制台 `BrandMark`、两个 tray 窗口内联 SVG，以及 `apps/tray-app/src-tauri/icons/` 的四态 16/32px PNG 与 ICO。`gen_icons.py` 已重写为同一距离场渲染器，`--verify` 通过。

## 验证与限制

- `cargo check -p meshlet-local-ipc -p meshlet-agent -p meshlet-tray` 通过。
- `cargo test -p meshlet-local-ipc`（4/4）与 `cargo test -p meshlet-agent --lib local_ipc`（3/3）通过；agent 全量集成测试在本机被安全策略拦截（`reg.exe`/`sc.exe` 列入黑名单），非代码失败。
- 前端 `dist` 与源码逐字一致（`cmp` 通过）。
- 图标生成器自检：4 态 × 2 尺寸、颜色纯净、中心节点存在、角落透明。
- 限制：`meshlet-tray.exe` 真机验收在项目 README 中仍标记为待完成；本机没有 agent 运行，预览使用示意数据。
