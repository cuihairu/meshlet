# Agent 自更新自动重启闭环（2026-12-04）

## 背景与问题

更新前 agent 的 `self_update.rs` 直接把下载的二进制覆盖到当前 exe，然后写一个
`restart-requested.json` 标记。存在两个缺陷：

1. **Windows 上无法覆盖正在运行的 exe**：运行中的 `.exe` 被系统锁定，`rename`/写
   都会失败（os error 5/32）；即便 POSIX 上 rename 可行，就地写映射中的二进制也不安全。
2. **标记没有消费方**：`restart-requested.json` 只有生产方，没有任何进程读取它去
   完成"停服务 → 替换 → 拉起"。结果新版本下载落盘后，运行中的仍是旧进程，更新不生效；
   用户只能手动"先关老、再装新"。

## 设计：staging + 独立 updater

更新的核心约束是"agent 不能替换自己"，因此把替换动作交给一个**短命的独立进程**
（`meshlet-cli __apply-update <state_dir>`，CLI 二进制随发行包一起发布，且不在服务锁
定状态）。完整链路：

```
agent.tick()
  └─ maybe_self_update()                      # upgrade.enabled + 到期
       ├─ fetch /api/v1/update-manifest        # 语义化版本比较
       ├─ download + SHA-256 校验
       ├─ stage: 写 <exe_dir>/.meshlet-agent.update   # 同目录 → rename 不跨文件系统
       ├─ write marker: <state_dir>/restart-requested.json
       │    { schema, from/to_version, target, staging, agent_pid, hosting, created_at }
       ├─ spawn detached: meshlet-cli __apply-update <state_dir>
       └─ update_exit = true
  └─ run_loop 检测到 update_exit → 优雅退出（释放单实例锁 + IPC socket）

meshlet-cli __apply-update <state_dir>
  ├─ read marker（schema 不符 / 缺失 → 无操作，fail-closed）
  ├─ 等 agent_pid 退出（≤30s，跨平台 PID 存活检测）
  ├─ 停托管服务（Windows: sc stop / Linux: systemctl stop；已停视为正常）
  ├─ 原子替换（备份 *.previous → rename staging → target；失败回滚）
  ├─ 拉起：服务模式 sc/systemctl start；用户模式 spawn detached 新二进制
  └─ 清 marker；任一步失败保留 marker 供重试
```

### 关键决策

- **staging 与目标同目录**：`std::fs::rename` 跨文件系统会失败，故 staged payload
  放在 exe 同目录的隐藏文件 `.meshlet-agent.update`，保证最终 rename 是单文件系统原子操作。
- **托管方式随标记传递**：`Hosting::{User, WindowsService, Systemd}` 由 agent 推断
  （Windows 看 `--service`，Linux 看 `INVOCATION_ID` 环境变量）。updater 据此决定 stop/start
  还是 spawn。service_name 固定（`MeshletAgent` / `meshlet-agent`）。
- **PID 退出闸门是真正的"解锁"保障**：停服务只是额外保险（agent 已自行优雅退出时
  `sc stop` 返回非 0 属正常，不视为失败）。PID 未退出则拒绝替换，避免锁定时写文件。
- **标记 schema = 1**：读取方遇到更新 schema 或字段非法直接当作"无更新"，防止回滚后的
  旧 agent 误用新标记。写入用 temp + rename 原子落盘，避免半写标记。
- **失败保留标记**：替换成功但拉起失败时，二进制已是新版本、标记仍在，下一次 agent/CLI
  启动可重试 start，不会把节点永久留在"已替换未启动"状态。

## 故障路径

| 场景 | 行为 |
|------|------|
| staging 下载/SHA 校验失败 | 不写标记，agent 继续运行，下轮重试 |
| CLI 找不到 / spawn 失败 | 清除已写标记，agent 继续运行，下轮重试 |
| agent PID 30s 内未退出 | 拒绝替换，标记保留，CLI 退出码 1 |
| 替换 rename 失败 | 从 `.previous` 回滚，标记保留 |
| start 失败 | 标记保留，下次可重试；不回滚已替换的二进制（新版本本身有效） |

## 验证边界

- 已验证：`meshlet-updater` 8 个单测（标记 round-trip/schema 拒绝、plan 校验、原子替换+
  备份、service 编排顺序 stop→replace→start→clear、user 模式 spawn、agent 存活拒绝、start
  失败保留标记）；agent 233、cli 14、fmt/clippy 全绿。
- **需真机/CI（沙箱不可做）**：Windows SCM 下 `sc stop/start` 与 LocalSystem 对 exe 目录的
  写权限；systemd `Restart=on-failure` 与 updater `systemctl start` 的配合；detached spawn
  在 HKCU Run 场景下脱离父进程存活。这些依赖真实服务管理器，需在 dataplane CI 或真机验收。

## 与其它机制的关系

- 手动升级仍完全有效：`install.ps1` / `install.sh` 的"先停进程 → 覆盖 → 重启"路径不变，
  自更新是给它补上"无需人工介入"的自动闭环。
- 配置/密钥保留：自更新只替换 agent 二进制，`agent.toml`、私钥、ledger 均不触碰。
- ADR-007/008 数据面不变：本闭环只动进程生命周期与磁盘二进制。
