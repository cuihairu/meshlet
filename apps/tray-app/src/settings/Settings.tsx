import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { currentLang, dictionary, type Lang } from '../shared/lang';
import { invoke } from '../shared/tauri';
import type {
  CommandEntry,
  ConfigView,
  DirectPeerView,
  DoctorReport,
  DirectMode,
  HostInfoSnapshotView,
  McpStatusView,
  NetworkDiagnostics,
  PeersReport,
  PublishedServiceView,
  ServicePublishView,
  SshSyncStatusView,
  StatusReport,
  StatusTier,
  VersionsSnapshot,
} from '../shared/api-types';
import { statusDetailLabel, statusDetailText } from '../shared/api-types';

type Zone = 'conn' | 'direct' | 'svc' | 'diag' | 'cmd' | 'gen';
type Message = { text: string; error?: boolean } | null;

const t = dictionary({
  en: {
    title: 'Meshlet Settings', tabs: { conn: 'Connection', direct: 'Direct', svc: 'Services', diag: 'Diagnostics', cmd: 'Commands', gen: 'General' },
    tunnelState: 'Tunnel state', overlayIp: 'Overlay IP', channel: 'Release channel', wgBackend: 'WireGuard backend', backendService: 'external wireguard.exe', backendNt: 'embedded WireGuardNT', backendMacBoringtun: 'macOS boringtun', serverVer: 'Server version', latestVer: 'Highest version', verTitle: 'Versions', hubCfg: 'Hub', server: 'Server URL', device: 'Device Name', hub: 'Hub Endpoint', save: 'Save', close: 'Close', saved: 'Saved. Restart agent to apply.', saveFailed: 'Save failed: ', peers: 'WireGuard peers (Hub link)', noPeers: 'No WireGuard peers', lastHandshake: 'Last handshake', never: 'never', relayedHandshake: '— (relayed via hub, no direct handshake)',
    directTitle: 'Direct peers', directCols: ['Name', 'VIP', 'Endpoint', 'Mode', 'RTT', 'Direct handshake', 'OS / version', 'Services'], noDirect: 'No direct peers', directSummary: '{total} peers · {direct} direct · {pending} connecting', directHint: 'RTT and direct handshake appear only after a P2P link is established. Relayed peers carry traffic over the Hub link above and have no direct handshake.', modeDirect: 'direct', modePending: 'connecting', modeRelay: 'via hub', rttMeasured: 'measured', rttProbeFailed: 'probe failed', rttUnprobed: 'not probed', rttHandshakeFresh: 'handshake fresh', rttNoPath: 'no direct path', handshakeHint: 'No direct handshake until a P2P link is established', copyHint: 'Double-click to copy', copyFailed: 'Copy failed', copied: 'Copied',
    verCols: ['Node', 'Version', 'State'], verServer: 'Server (hub)', verSelf: 'This device', verCurrent: 'Current version', compiledAt: 'Compiled', compiler: 'Compiler', verStale: 'The version snapshot is outdated: it was written by a previous build, so the comparison below may be wrong. It refreshes after the agent reports again.', verLatest: 'Up to date', verOutdated: 'Below the highest', verUnknown: 'Not reported', verSummary: '{outdated} below the highest version', verSummaryOk: 'The server and every node are on the highest version.', verNoData: 'No version information yet. It appears after the agent’s first heartbeat.', verHint: 'Red indicates a version below the highest. Nodes that do not report a version may be running an older agent.', verNoSnapshot: 'No versions.json was found in the agent state directory. The agent writes it after its first successful heartbeat.', verReadFailed: 'The version snapshot could not be read; see the read error above.', channelBuildDefault: 'This build belongs to the {channel} channel. Nothing is configured in agent.toml yet, so the build’s channel is reported; choosing one writes it to the config.', channelFailed: 'Could not switch the release channel: ',
    readFailed: 'Read failed: ', statusUnknown: 'Unknown', statusError: 'Cannot read status', ipcMissing: 'Tauri IPC unavailable', sourceSocket: 'agent socket', sourceFiles: 'local files', agentRunning: 'agent running', agentStopped: 'agent stopped', startAgent: 'Start agent', diagLoading: 'Collecting diagnostics...', diagFailed: 'Diagnostics failed: ', routes: 'Route table', ifaces: 'Interfaces', wg: 'WireGuard peers', diagCols: ['Interface', 'Address', 'State', 'MTU', 'Hardware'], wgCols: ['Endpoint', 'AllowedIPs', 'Handshake', 'Traffic'], notCollected: '(not collected)', noPeersWg: '(no direct peers)',
    autostart: 'Start with Windows', anim: 'Animations', lang: 'Language', logDir: 'Open log directory', logDirFailed: 'Open failed: ', autostartFailed: 'Autostart change failed: ', guardH2: 'Quit password', guard: 'Status', guardOn: 'On — password required to quit', guardOff: 'Not set', guardCurrent: 'Current password', guardNew: 'New password', guardSetBtn: 'Set password', guardChangeBtn: 'Change password', guardClearBtn: 'Remove password', guardMinLen: 'Password must be at least 4 characters', guardSetOk: 'Quit password set', guardChangeOk: 'Quit password changed', guardClearOk: 'Quit password removed', guardFailed: 'Operation failed: ', groupLabels: { connection: 'Connection management', diagnostics: 'Diagnostics', config: 'Configuration', service: 'Service control' }, copy: 'Copy',
    sshH2: 'SSH config', sshEnabled: 'Generate SSH config', sshInclude: 'Add Include line to ~/.ssh/config', sshHint: 'Writes every peer as an SSH host alias into ~/.meshlet/ssh_config, so `ssh <alias>` reaches its overlay address. The agent applies it on its next plan sync.', sshStatusInclude: 'Include line', sshFragment: 'Fragment file', sshHosts: 'Hosts synced', sshStatusNone: 'No sync status yet — it appears after the first sync round (turn the switch on and save).', sshIncludeOff: 'not needed (sync off)', sshIncludePresent: 'present', sshIncludeManaged: 'added by meshlet', sshIncludeManual: 'add manually', sshSaved: 'SSH config saved. The agent applies it on its next plan sync.', sshFailed: 'Save failed: ', backendSaved: 'Backend saved. Restart the agent to switch.', backendFailed: 'Backend change failed: ', backendRestartHint: 'The saved backend takes effect after the agent restarts.',
    mcpH2: 'Local MCP service', mcpEnabled: 'Enable MCP (loopback only)', mcpPort: 'Port (0 = random)', mcpHint: 'Lets AI clients query this machine’s mesh facts over loopback HTTP; the real port is written to mcp.json in the agent state directory. Off by default. Restart the agent to apply.', mcpRunning: 'Running', mcpStopped: 'Not running', mcpListen: 'Listen address', mcpPid: 'Agent PID', mcpEndpoint: 'Endpoint', mcpConfiguredPort: 'Configured port', mcpRandomPort: 'random', mcpReasonDisabled: 'MCP is disabled in agent.toml', mcpReasonNotRestarted: 'Saved; restart the agent to open the loopback listener', mcpReasonPortNotListening: 'Handoff file exists but the loopback port is not listening',
    upgradeH2: 'Automatic upgrade', upgradeEnabled: 'Check for new releases', upgradeInterval: 'Check interval (seconds)', upgradeProxy: 'Update proxy', upgradeProxyHint: 'HTTP proxy for release downloads only (e.g. http://127.0.0.1:7897). Leave empty to follow HTTP_PROXY/HTTPS_PROXY. The hub connection never uses it. Restart the agent to apply.', upgradeInvalidProxy: 'Proxy must be an http:// URL with a host', upgradeHint: 'How often the agent checks the selected release channel (the channel selector is above). Restart the agent to apply.', upgradeInvalidInterval: 'Interval must be at least 1 second',
    dcH2: 'Direct connect (P2P)', dcEnabled: 'Enable direct connect', dcPort: 'Listen port (UDP)', dcLan: 'LAN neighbour discovery', dcHint: 'Lets peers reach each other without the hub; the listen port must be allowed through the firewall. LAN discovery finds same-L2 neighbours by UDP broadcast — turn it on on every node of the segment. Restart the agent to apply.', dcInvalidPort: 'Listen port must be 1–65535',
    egressH2: 'Multi-egress failover', egressActive: 'Uplink priority (interface names, comma-separated)', egressMetered: 'Metered uplinks (comma-separated)', egressHint: 'Priority-ordered uplinks: the first is primary, the rest are backups; each name must carry its own default route, and every metered name must appear in the priority list. Leave both empty to leave the system default routes untouched (feature off). Restart the agent to apply.',
    trayH2: 'Desktop integration', trayNotify: 'Desktop notifications', traySni: 'StatusNotifierItem (Linux)', trayHint: 'Both are explicit opt-ins; by default the agent publishes no local popups. Restart the agent to apply.',
    doctorTitle: 'Built-in doctor', doctorHealthy: 'Healthy', doctorDegraded: 'Degraded', doctorLoading: 'Running host checks...', doctorFailed: 'Doctor check failed: ', doctorSummary: 'data plane: {dp} · stats handle: {stats} · checks: {checks} · breaker trips: {trips}', doctorRepair: 'Repair', doctorAccepted: 'Repair accepted: {code}', doctorRejected: 'Repair deferred: ',
    svcTitle: 'Published services (this node)', svcHost: 'This node OS', svcReported: 'Last reported to Hub', svcHint: 'Listening TCP services (SSH, RDP, web ports, custom services) are discovered automatically. Just switch on Publish and optionally restrict allow_ips (exact IPv4 or CIDR; empty = every mesh peer). No port entry needed.', svcName: 'Name', svcPort: 'Port', svcProtocol: 'Protocol', svcLaunch: 'Launch', svcAllowIps: 'allow_ips', svcAllowPlaceholder: 'e.g. 10.240.0.7, 10.240.0.0/16', svcEnable: 'Publish', svcRemove: 'Remove', svcAdd: 'Add service', svcSave: 'Save & refresh', svcRediscover: 'Rediscover', svcSaved: 'Services saved and refreshed with the agent', svcSaveFailed: 'Save failed: ', svcInvalid: 'Invalid service: ', svcNoServices: 'No listening services discovered yet. Start SSH / RDP or another TCP service, then click Rediscover.', svcOsUnknown: 'Unknown OS', svcNeverReported: 'Not reported yet', svcAdvertised: 'advertised', svcListeningOn: 'listening (off)', svcNotListening: 'not listening', svcLaunchAuto: 'auto', svcLaunchSsh: 'SSH terminal', svcLaunchRdp: 'Remote Desktop', svcLaunchHttp: 'Browser (HTTP)', svcLaunchCopy: 'Copy IP:port', svcLaunchFailed: 'Open failed: ', svcNoPeerAccess: 'Blocked by allow_ips', svcNewName: 'new-service', svcUnavailable: 'Host info unavailable: ', svcRefreshFailed: 'Refresh failed: ', svcCountHint: 'Click to expand available services', svcExpandTitle: 'Services on {name}', svcExpandEmpty: 'No accessible services published by this peer', svcExpandBlocked: '{n} service(s) blocked by allow_ips', svcOpenLocal: 'This node’s services', svcLaunchKind: 'Open via',
  },
  zh: {
    title: 'Meshlet 设置', tabs: { conn: '连接', direct: '直连', svc: '本机服务', diag: '诊断', cmd: '命令', gen: '常规' },
    tunnelState: '隧道状态', overlayIp: '本机 overlay IP', channel: '发布渠道', wgBackend: 'WireGuard 后端', backendService: '外部 wireguard.exe', backendNt: '内置 WireGuardNT', backendMacBoringtun: 'macOS boringtun', serverVer: '服务器版本', latestVer: '最高版本', verTitle: '版本', hubCfg: 'Hub 配置', server: '服务器地址', device: '设备名称', hub: 'Hub 端点', save: '保存', close: '关闭', saved: '已保存，重启 agent 后生效', saveFailed: '保存失败: ', peers: 'WireGuard 对端（Hub 链路）', noPeers: '暂无 WireGuard 对端', lastHandshake: '最近握手', never: '从未', relayedHandshake: '—（经 Hub 中继，无直连握手）',
    directTitle: '直连对端', directCols: ['名称', '虚拟 IP', '端点', '模式', 'RTT', '直连握手', '系统 / 版本', '服务'], noDirect: '暂无直连对端', directSummary: '共 {total} 个对端 · {direct} 个直连 · {pending} 个建立中', directHint: 'RTT / 直连握手仅在 P2P 直连建立后才有值；经 Hub 中继的对端流量走上方 Hub 链路，没有直连握手。', modeDirect: '直连', modePending: '建立中', modeRelay: '经 Hub 中继', rttMeasured: '实测', rttProbeFailed: '探测失败', rttUnprobed: '未探测', rttHandshakeFresh: '握手新鲜', rttNoPath: '无直连路径', handshakeHint: 'P2P 直连建立后才会产生直连握手', copyHint: '双击复制', copyFailed: '复制失败', copied: '已复制',
    verCols: ['节点', '版本', '状态'], verServer: '服务器（Hub）', verSelf: '本机', verCurrent: '当前版本', compiledAt: '编译时间', compiler: '编译器', verStale: '版本快照已过期：它由旧构建写入，下方对比可能不准确。agent 重新上报后会自动刷新。', verLatest: '已是最高', verOutdated: '低于最高版本', verUnknown: '未上报', verSummary: '{outdated} 个低于最高版本', verSummaryOk: '服务器和所有节点都是最高版本。', verNoData: '暂无版本信息，agent 首次心跳后出现。', verHint: '红色表示低于最高版本，建议优先升级。未上报版本的节点可能运行着较旧的 agent。', verNoSnapshot: '在 agent 状态目录中未找到 versions.json。agent 首次心跳成功后才会写入该文件。', verReadFailed: '版本快照读取失败，详见上方的读取错误。', channelBuildDefault: '本构建属于 {channel} 渠道。agent.toml 里尚未配置渠道，因此显示构建自带的渠道；选择一个渠道会写入配置文件。', channelFailed: '切换发布渠道失败：',
    readFailed: '读取失败: ', statusUnknown: '未知', statusError: '无法读取状态', ipcMissing: 'Tauri IPC 不可用', sourceSocket: 'agent socket', sourceFiles: '本地文件', agentRunning: 'agent 运行中', agentStopped: 'agent 未运行', startAgent: '拉起 agent', diagLoading: '诊断采集中...', diagFailed: '诊断失败: ', routes: '路由表', ifaces: '接口清单', wg: 'WireGuard 对端', diagCols: ['接口', '地址', '状态', 'MTU', '硬件'], wgCols: ['端点', 'AllowedIPs', '握手', '流量'], notCollected: '(未采集到)', noPeersWg: '(无直连对端)',
    autostart: '开机自启', anim: '动效', lang: '语言', logDir: '打开日志目录', logDirFailed: '打开失败: ', autostartFailed: '自启设置失败: ', guardH2: '退出密码', guard: '状态', guardOn: '已开启（退出时需验证）', guardOff: '未设置', guardCurrent: '当前密码', guardNew: '新密码', guardSetBtn: '设置密码', guardChangeBtn: '修改密码', guardClearBtn: '清除密码', guardMinLen: '密码至少 4 位', guardSetOk: '退出密码已设置', guardChangeOk: '退出密码已修改', guardClearOk: '退出密码已清除', guardFailed: '操作失败: ', groupLabels: { connection: '连接管理', diagnostics: '诊断', config: '配置', service: '服务控制' }, copy: '复制',
    sshH2: 'SSH 配置', sshEnabled: '生成 SSH 配置', sshInclude: '自动写入 ~/.ssh/config 的 Include 行', sshHint: '把每个对端写成 SSH 主机别名（~/.meshlet/ssh_config），`ssh <别名>` 直达其 overlay 地址。agent 下一轮计划同步后生效。', sshStatusInclude: 'Include 行', sshFragment: '片段文件', sshHosts: '已同步主机', sshStatusNone: '暂无同步状态——打开开关并保存后，agent 完成第一轮同步即显示。', sshIncludeOff: '无需（同步关闭）', sshIncludePresent: '已存在', sshIncludeManaged: '由 meshlet 添加', sshIncludeManual: '需手动添加', sshSaved: 'SSH 配置已保存，agent 下一轮计划同步生效。', sshFailed: '保存失败: ', backendSaved: '后端已保存，重启 agent 生效。', backendFailed: '后端切换失败: ', backendRestartHint: '保存的后端在 agent 重启后生效。',
    mcpH2: '本地 MCP 服务', mcpEnabled: '开启 MCP（仅回环）', mcpPort: '端口（0 = 随机）', mcpHint: '让 AI 客户端通过回环 HTTP 查询本机的 mesh 信息；实际端口写入 agent 状态目录的 mcp.json。默认关闭。重启 agent 生效。', mcpRunning: '运行中', mcpStopped: '未运行', mcpListen: '监听地址', mcpPid: 'Agent PID', mcpEndpoint: '接入地址', mcpConfiguredPort: '配置端口', mcpRandomPort: '随机', mcpReasonDisabled: 'agent.toml 中未开启 MCP', mcpReasonNotRestarted: '已保存，重启 agent 后才会打开回环监听', mcpReasonPortNotListening: '存在握手文件，但回环端口未监听',
    upgradeH2: '自动升级', upgradeEnabled: '检查新版本', upgradeInterval: '检查间隔（秒）', upgradeProxy: '更新代理', upgradeProxyHint: '仅用于下载新版本的 HTTP 代理（如 http://127.0.0.1:7897）。留空则跟随 HTTP_PROXY/HTTPS_PROXY 环境变量；连接 Hub 的流量不走此代理。重启 agent 生效。', upgradeInvalidProxy: '代理必须是带主机的 http:// URL', upgradeHint: 'agent 按此间隔检查所选发布渠道（渠道选择器在上方）。重启 agent 生效。', upgradeInvalidInterval: '间隔必须至少为 1 秒',
    dcH2: '直连（P2P）', dcEnabled: '开启直连', dcPort: '监听端口（UDP）', dcLan: '局域网邻居发现', dcHint: '让对端无需经过 hub 互联；监听端口需放行防火墙。邻居发现通过 UDP 广播找同网段节点——网段内每台节点都要开启。重启 agent 生效。', dcInvalidPort: '监听端口必须为 1–65535',
    egressH2: '多出口主备', egressActive: '上行优先级（接口名，逗号分隔）', egressMetered: '计费上行（逗号分隔）', egressHint: '按优先级排列上行：第一个为主用，其余为备用；每个名字需自带默认路由，且计费项必须出现在优先级列表中。两者都留空则不改动系统默认路由（功能关闭）。重启 agent 生效。',
    trayH2: '桌面集成', trayNotify: '桌面通知', traySni: 'StatusNotifierItem（Linux）', trayHint: '两项均为显式开启；默认 agent 不弹本地通知。重启 agent 生效。',
    doctorTitle: '内置健康检查', doctorHealthy: '健康', doctorDegraded: '存在异常', doctorLoading: '正在执行宿主检查...', doctorFailed: '健康检查失败: ', doctorSummary: '数据面: {dp} · 统计句柄: {stats} · 检查轮次: {checks} · 熔断次数: {trips}', doctorRepair: '一键修复', doctorAccepted: '已提交幂等修复: {code}', doctorRejected: '修复被拒绝/熔断: ',
    svcTitle: '本机公开的服务', svcHost: '本机系统', svcReported: '最近上报到 Hub', svcHint: '自动发现本机正在监听的 TCP 服务（SSH、RDP、常见 Web 端口及其他对外服务）。只需打开发布开关，按需限制 allow_ips（精确 IPv4 或 CIDR；留空表示所有 mesh 节点可见），无需填写端口。', svcName: '服务名', svcPort: '端口', svcProtocol: '协议', svcLaunch: '打开方式', svcAllowIps: '允许 IP', svcAllowPlaceholder: '例如 10.240.0.7, 10.240.0.0/16', svcEnable: '发布', svcRemove: '删除', svcAdd: '添加服务', svcSave: '保存并刷新', svcRediscover: '重新发现', svcSaved: '服务已保存并同步到 agent', svcSaveFailed: '保存失败: ', svcInvalid: '服务配置无效: ', svcNoServices: '暂未发现正在监听的服务。启动 SSH / RDP 或其他 TCP 服务后点击「重新发现」。', svcOsUnknown: '未知系统', svcNeverReported: '尚未上报', svcAdvertised: '已发布', svcListeningOn: '监听中（未发布）', svcNotListening: '未监听', svcLaunchAuto: '自动识别', svcLaunchSsh: 'SSH 终端', svcLaunchRdp: '远程桌面', svcLaunchHttp: '浏览器（HTTP）', svcLaunchCopy: '复制 IP:端口', svcLaunchFailed: '打开失败: ', svcNoPeerAccess: '当前 IP 不在 allow_ips 中', svcNewName: '新服务', svcUnavailable: '无法读取本机服务: ', svcRefreshFailed: '刷新失败: ', svcCountHint: '点击展开可访问的服务', svcExpandTitle: '{name} 已开启的服务', svcExpandEmpty: '该对端暂无可访问的服务', svcExpandBlocked: '有 {n} 个服务因 allow_ips 不可访问', svcOpenLocal: '查看本机服务', svcLaunchKind: '打开方式',
  },
});

type Texts = ReturnType<typeof t>;

function bytes(n: number): string {
  if (!Number.isFinite(n)) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}
/** `epoch` is Unix seconds; `null` (no handshake yet) renders as "never". */
function time(epoch: number | null, lang: Lang, t: Texts): string {
  if (epoch === null || epoch <= 0) return t.never;
  const secs = Math.max(0, Math.floor(Date.now() / 1000) - epoch);
  if (secs < 60) return lang === 'zh' ? `${secs} 秒前` : `${secs}s ago`;
  if (secs < 3600) return lang === 'zh' ? `${Math.floor(secs / 60)} 分钟前` : `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return lang === 'zh' ? `${Math.floor(secs / 3600)} 小时前` : `${Math.floor(secs / 3600)}h ago`;
  return new Date(epoch * 1000).toLocaleString(lang === 'zh' ? 'zh-CN' : 'en-US');
}
function Icon({ children }: { children: React.ReactNode }) { return <svg viewBox="0 0 20 20" aria-hidden="true">{children}</svg>; }

export function Settings() {
  const lang = currentLang();
  const text = useMemo(() => t(lang), [lang]);
  const [zone, setZone] = useState<Zone>('conn');
  const [status, setStatus] = useState<StatusReport | null>(null);
  const [startAgentMsg, setStartAgentMsg] = useState<string | null>(null);
  const [config, setConfig] = useState<ConfigView | null>(null);
  const [form, setForm] = useState({ serverUrl: '', deviceName: '', hubEndpoint: '' });
  const [peerSnapshot, setPeerSnapshot] = useState<PeersReport | null>(null);
  const [peerError, setPeerError] = useState('');
  const peersInFlight = useRef(false);
  const [direct, setDirect] = useState<DirectPeerView[]>([]);
  // Only one peer's service drawer is open at a time so the direct table stays compact.
  const [expandedPeer, setExpandedPeer] = useState<string | null>(null);
  const [diag, setDiag] = useState<NetworkDiagnostics | null>(null);
  const [versions, setVersions] = useState<VersionsSnapshot | null>(null);
  const [channel, setChannel] = useState('');
  // Channel this binary was built for. Shown next to the selector so "no channel
  // configured" is explainable: the board falls back to the build's own channel
  // instead of claiming a release the machine may never have been on.
  const [defaultChannel, setDefaultChannel] = useState('');
  // Channels come from the updater core, not a hard-coded two-option toggle.
  const [releaseChannels, setReleaseChannels] = useState<string[]>(['stable', 'dev']);
  // Build metadata injected at compile time. Used for the "current version" row
  // because `versions.json` is only written after a successful heartbeat: a stale
  // file would otherwise claim this machine runs a build it replaced days ago.
  const [buildInfo, setBuildInfo] = useState<{ version: string; channel: string; compiled_at: string; compiler: string } | null>(null);
  const [tunnelBackend, setTunnelBackend] = useState('');
  // Pending backend selection: starts at the loaded value, saved explicitly via
  // `set_tunnel_backend` (the select never writes on change alone, so opening
  // Settings can never switch the backend by accident).
  const [backendChoice, setBackendChoice] = useState('');
  const [backendSaving, setBackendSaving] = useState(false);
  // SSH config sync switches (agent.toml `[ssh_config_sync]`), loaded with the
  // config and saved through their own command — the connection form's Save
  // never touches them.
  const [sshEnabled, setSshEnabled] = useState(false);
  const [sshInclude, setSshInclude] = useState(false);
  const [sshSaving, setSshSaving] = useState(false);
  const [sshStatus, setSshStatus] = useState<SshSyncStatusView | null>(null);
  // ---- P1 advanced settings (agent.toml, each saved via its own command) ----
  // Direct connect: `null` = key absent in the file → the agent default shows
  // (enabled on, port 51820, LAN discovery off). The form always holds real
  // values once loaded so the inputs are editable; saving writes all three keys.
  const [dcEnabled, setDcEnabled] = useState(true);
  const [dcPort, setDcPort] = useState('51820');
  const [dcLan, setDcLan] = useState(false);
  const [dcSaving, setDcSaving] = useState(false);
  // Multi-egress lists: comma-separated interface names, both empty = off.
  const [egressActive, setEgressActive] = useState('');
  const [egressMetered, setEgressMetered] = useState('');
  const [egressSaving, setEgressSaving] = useState(false);
  // Local MCP service: port `0` = random.
  const [mcpEnabled, setMcpEnabled] = useState(false);
  const [mcpPort, setMcpPort] = useState('0');
  const [mcpSaving, setMcpSaving] = useState(false);
  const [mcpStatus, setMcpStatus] = useState<McpStatusView | null>(null);
  // Platform comes from the tray binary; Linux-only controls are hidden elsewhere.
  const [platform, setPlatform] = useState('windows');
  // Upgrade schedule (channel lives in `set_channel` on the Connection tab).
  const [upgradeEnabled, setUpgradeEnabled] = useState(false);
  const [upgradeInterval, setUpgradeInterval] = useState('86400');
  const [upgradeProxy, setUpgradeProxy] = useState('');
  const [upgradeSaving, setUpgradeSaving] = useState(false);
  // Desktop integration switches (agent `[tray]`, both off by default).
  const [trayNotify, setTrayNotify] = useState(false);
  const [traySni, setTraySni] = useState(false);
  const [traySaving, setTraySaving] = useState(false);
  const [commands, setCommands] = useState<CommandEntry[]>([]);
  const [message, setMessage] = useState<Message>(null);
  const [diagMessage, setDiagMessage] = useState<string>(text.diagLoading);
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [doctorMsg, setDoctorMsg] = useState('');
  const [repairing, setRepairing] = useState('');
  // Local published services: the agent's in-memory HostInfoSnapshot over local IPC.
  // The editable rows are drafts (port/allow_ips as text) so partial input never
  // collapses into 0 while the user types; `saveServices` validates before IPC.
  const [hostInfo, setHostInfo] = useState<HostInfoSnapshotView | null>(null);
  const [serviceDrafts, setServiceDrafts] = useState<ServiceDraft[]>([]);
  const [svcSaving, setSvcSaving] = useState(false);
  const [svcError, setSvcError] = useState('');
  /** `diagMessage` is an error, not a pending read (drives the banner palette). */
  const [diagFailed, setDiagFailed] = useState(false);
  const [readError, setReadError] = useState('');
  const [ipcReady, setIpcReady] = useState(false);
  const [autostart, setAutostart] = useState(false);
  const [animations, setAnimations] = useState(localStorage.getItem('meshlet-anim') !== 'off');
  const [guardSet, setGuardSet] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [copyToast, setCopyToast] = useState('');

  const notify = useCallback((next: Message) => {
    setMessage(next);
    window.setTimeout(() => setMessage(null), 3200);
  }, []);
  const refresh = useCallback(async () => {
    try { setStatus(await invoke('get_status')); setReadError(''); } catch { setReadError(text.statusError); }
    if (!peersInFlight.current) {
      peersInFlight.current = true;
      try {
        setPeerSnapshot(await invoke('get_peers'));
        setPeerError('');
      } catch (error) {
        setPeerError(String(error));
      } finally {
        peersInFlight.current = false;
      }
    }
    try { setVersions(await invoke('get_versions')); } catch (error) { setReadError(`${text.readFailed}${String(error)}`); }
    try { setChannel(await invoke('get_channel')); } catch { /* keep the previous label */ }
    try { setDefaultChannel(await invoke('get_default_channel')); } catch { /* label stays blank */ }
    try { setReleaseChannels(await invoke('get_release_channels')); } catch { /* keep core default list */ }
    try { setPlatform(await invoke('get_host_platform')); } catch { /* keep default */ }
    try { setMcpStatus(await invoke('get_mcp_status')); } catch { /* keep previous status */ }
    try { setBuildInfo(await invoke('get_build_info')); } catch { /* rows fall back below */ }
    try { setTunnelBackend(await invoke('get_tunnel_backend')); } catch { /* keep the previous label */ }
  }, [text]);
  const loadConfig = useCallback(async () => {
    try {
      const cfg = await invoke('get_config'); setConfig(cfg);
      setForm({ serverUrl: cfg.server_url ?? '', deviceName: cfg.device_name ?? '', hubEndpoint: cfg.hub_endpoint ?? '' });
      // `null` (section absent) = the agent's own default: SSH sync off, no
      // Include management. `tunnel_backend` empty = absent, same story. The
      // P1 fields follow the same rule — absent means the agent default (DC on
      // at 51820, egress off, MCP off, upgrade off, tray off), which is what
      // the form shows; saving then writes explicit values.
      setSshEnabled(cfg.ssh_config_sync_enabled ?? false);
      setSshInclude(cfg.ssh_config_sync_manage_include ?? false);
      setBackendChoice(cfg.tunnel_backend || 'service');
      setDcEnabled(cfg.direct_connect_enabled ?? true);
      setDcPort(String(cfg.direct_connect_listen_port ?? 51820));
      setDcLan(cfg.direct_connect_lan_discovery ?? false);
      setEgressActive((cfg.egress_active_backup ?? []).join(', '));
      setEgressMetered((cfg.egress_metered ?? []).join(', '));
      setMcpEnabled(cfg.mcp_enabled ?? false);
      setMcpPort(String(cfg.mcp_port ?? 0));
      setUpgradeEnabled(cfg.upgrade_enabled ?? false);
      setUpgradeInterval(String(cfg.upgrade_check_interval_secs ?? 86400));
      setUpgradeProxy(cfg.upgrade_proxy ?? '');
      setTrayNotify(cfg.tray_notifications ?? false);
      setTraySni(cfg.tray_status_notifier_item ?? false);
    } catch { /* keep empty editable fields when config is unavailable */ }
  }, []);
  // The agent's `{state_dir}/ssh-sync.json` — display only; `null` before the
  // first sync round.
  const loadSshStatus = useCallback(async () => {
    try { setSshStatus(await invoke('get_ssh_sync_status')); } catch { /* card stays on the "none yet" hint */ }
  }, []);
  // `get_diag` shells out to several Windows tools (PowerShell, route, netsh)
  // and routinely takes 1-3s. The polling effect below fires every 5s, so
  // without this guard each tick re-armed `diagMessage` while the previous
  // request was still in flight: the "Collecting diagnostics..." banner never
  // cleared (it flashed forever on the Diagnostics tab). Same pattern as
  // `peersInFlight` above.
  const diagInFlight = useRef(false);
  // Whether a diagnostics payload has ever arrived. Only the first fetch shows
  // the loading banner; later polls are silent. Showing it on every tick swapped
  // the whole diagnostics block for a one-line banner and back every 5s, which
  // reads as a full page reload even though only one state changed.
  const hasDiag = useRef(false);
  const loadDoctor = useCallback(async () => {
    try {
      setDoctor(await invoke('get_doctor_report'));
      setDoctorMsg('');
    } catch (error) {
      setDoctorMsg(`${text.doctorFailed}${String(error)}`);
    }
  }, [text.doctorFailed]);
  const runRepair = async (code: string) => {
    setRepairing(code);
    try {
      const outcome = await invoke('doctor_repair', { code });
      setDoctorMsg(outcome.accepted
        ? text.doctorAccepted.replace('{code}', code)
        : `${text.doctorRejected}${outcome.reason}`);
      await loadDoctor();
    } catch (error) {
      setDoctorMsg(`${text.doctorFailed}${String(error)}`);
    } finally {
      setRepairing('');
    }
  };
  const loadDiag = useCallback(async () => {
    if (diagInFlight.current) return;
    diagInFlight.current = true;
    if (!hasDiag.current) setDiagMessage(text.diagLoading);
    setDiagFailed(false);
    try {
      setDiag(await invoke('get_diag'));
      hasDiag.current = true;
      setDiagMessage('');
    } catch (error) {
      // Keep the last good payload mounted: stale data plus a banner beats
      // blanking the panel, and it avoids unmounting the tables on a transient
      // failure.
      setDiagMessage(`${text.diagFailed}${String(error)}`);
      setDiagFailed(true);
    } finally {
      diagInFlight.current = false;
    }
  }, [text]);
  const loadDirect = useCallback(async () => {
    try { setDirect(await invoke('get_direct_peers')); }
    catch (error) { setReadError(`${text.readFailed}${String(error)}`); }
  }, [text]);
  const loadHostInfo = useCallback(async () => {
    try {
      const info = await invoke('get_host_info');
      setHostInfo(info);
      setServiceDrafts(draftsFromView(info.services ?? []));
      setSvcError('');
    } catch (error) {
      setSvcError(`${text.svcUnavailable}${String(error)}`);
    }
  }, [text.svcUnavailable]);
  const saveServices = async () => {
    let validated: ServicePublishView[];
    try {
      validated = draftsToView(serviceDrafts);
    } catch (error) {
      notify({ text: `${text.svcInvalid}${String(error)}`, error: true });
      return;
    }
    setSvcSaving(true);
    try {
      const info = await invoke('save_published_services', { services: validated });
      setHostInfo(info);
      setServiceDrafts(draftsFromView(info.services ?? []));
      setSvcError('');
      notify({ text: text.svcSaved });
    } catch (error) {
      notify({ text: `${text.svcSaveFailed}${String(error)}`, error: true });
    } finally { setSvcSaving(false); }
  };
  const openPeerService = async (peerName: string, overlayIp: string, svc: PublishedServiceView) => {
    const launch = svc.launch || inferLaunch(svc.name, svc.port);
    if (launch === 'copy') { await copy(`${overlayIp}:${svc.port}`); return; }
    try {
      // `name` carries the peer device name so the SSH launch builds the
      // `m-<device>` alias from SSH config sync (falling back to overlayIp).
      await invoke('launch_service', { overlayIp, name: peerName, launch, port: svc.port });
    } catch (error) {
      notify({ text: `${text.svcLaunchFailed}${String(error)}`, error: true });
    }
  };
  const loadCommands = useCallback(async () => {
    try { setCommands(await invoke('get_commands')); }
    catch (error) { setReadError(`${text.readFailed}${String(error)}`); }
  }, [text]);

  const activate = useCallback((next: Zone, anchor?: string) => {
    setZone(next);
    if (next === 'direct') void loadDirect();
    if (next === 'svc') void loadHostInfo();
    if (next === 'diag') void loadDiag();
    if (anchor) window.setTimeout(() => document.getElementById(anchor)?.scrollIntoView({ block: 'start' }), 0);
  }, [loadDiag, loadDirect, loadHostInfo]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.isComposing && !event.repeat) {
        void invoke('dismiss_window').catch(console.error);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);
  useEffect(() => {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    document.body.classList.toggle('no-anim', !animations);
  }, [animations, lang]);
  useEffect(() => {
    let active = true;
    let timer = 0;
    const started = Date.now();
    const poll = () => {
      const ready = Boolean((window as Window & { __TAURI_INTERNALS__?: { invoke?: unknown } }).__TAURI_INTERNALS__?.invoke);
      if (ready) {
        if (active) {
          setIpcReady(true);
          void refresh();
          void loadConfig();
          void loadSshStatus();
          void loadDiag();
          void loadDoctor();
          void loadDirect();
          void loadHostInfo();
          void loadCommands();
          void invoke('get_autostart').then(setAutostart).catch(() => setAutostart(false));
          void invoke('exit_guard_status').then(setGuardSet).catch(() => setGuardSet(false));
        }
        return;
      }
      if (Date.now() - started >= 5000) {
        if (active) { setIpcReady(false); setReadError(text.ipcMissing); }
        return;
      }
      timer = window.setTimeout(poll, 50);
    };
    poll();
    return () => { active = false; window.clearTimeout(timer); };
  }, [refresh, loadConfig, loadSshStatus, loadDiag, loadDoctor, loadDirect, loadHostInfo, loadCommands, text.ipcMissing]);
  useEffect(() => {
    if (!ipcReady) return;
    const timer = window.setInterval(() => {
      // Liveness heartbeat: if the renderer dies or the DOM never mounts,
      // the tray stops seeing this and rebuilds the window on next open.
      void invoke('settings_page_ready').catch(() => undefined);
      void refresh();
      if (zone === 'diag') { void loadDiag(); void loadDoctor(); }
      if (zone === 'direct') void loadDirect();
      // Don't overwrite in-progress service edits on the Services tab; refresh
      // the in-memory snapshot while any other tab is active.
      if (zone !== 'svc') void loadHostInfo();
      void invoke('get_mcp_status').then(setMcpStatus).catch(() => undefined);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [ipcReady, refresh, loadDiag, loadDoctor, loadDirect, loadHostInfo, zone]);
  useEffect(() => {
    const w = window as Window & { __gotoZone?: (value: string) => void };
    w.__gotoZone = (value) => {
      const mapping: Record<string, [Zone, string?]> = { routes: ['diag', 'routes-anchor'], ifaces: ['diag', 'ifaces-anchor'], wg: ['diag', 'wg-anchor'], peers: ['conn', 'peers-anchor'], conn: ['conn'], direct: ['direct'], svc: ['svc'], diag: ['diag'], cmd: ['cmd'], gen: ['gen'] };
      const target = mapping[value]; if (target) activate(target[0], target[1]);
    };
    return () => { delete w.__gotoZone; };
  }, [activate]);
  useEffect(() => { if (!ipcReady) return; void invoke('take_pending_goto').then((value) => { if (value) (window as Window & { __gotoZone?: (value: string) => void }).__gotoZone?.(value); }).catch(() => undefined); }, [ipcReady]);
  const save = async () => {
    try {
      await invoke('save_config', form);
      setConfig((prev) => prev ? { ...prev, server_url: form.serverUrl, device_name: form.deviceName, hub_endpoint: form.hubEndpoint } : prev);
      notify({ text: text.saved });
    }
    catch (error) { notify({ text: `${text.saveFailed}${String(error)}`, error: true }); }
  };
  const changeAutostart = async (enabled: boolean) => {
    const previous = autostart;
    setAutostart(enabled);
    try { await invoke('set_autostart', { enabled }); notify({ text: `${text.autostart}: ${enabled ? 'on' : 'off'}` }); }
    catch (error) { setAutostart(previous); notify({ text: `${text.autostartFailed}${String(error)}`, error: true }); }
  };
  // Switching the channel writes `agent.toml`; the agent picks it up on its next
  // upgrade check. Optimistic then reverted on failure, like autostart, so the
  // select never shows a value the file does not actually contain.
  const changeChannel = async (value: string) => {
    const previous = channel;
    setChannel(value);
    try { await invoke('set_channel', { channel: value }); notify({ text: `${text.channel}: ${value}` }); }
    catch (error) { setChannel(previous); notify({ text: `${text.channelFailed}${String(error)}`, error: true }); }
  };
  // Persist a backend switch to agent.toml; applied on the agent's next start.
  // Optimistic then reverted on failure, like autostart/channel.
  const saveBackend = async () => {
    if (!backendChoice || backendChoice === tunnelBackend) return;
    const previous = tunnelBackend;
    setBackendSaving(true);
    try {
      await invoke('set_tunnel_backend', { backend: backendChoice });
      setTunnelBackend(backendChoice);
      notify({ text: text.backendSaved });
    } catch (error) {
      setTunnelBackend(previous);
      setBackendChoice(previous);
      notify({ text: `${text.backendFailed}${String(error)}`, error: true });
    } finally { setBackendSaving(false); }
  };
  // Persist the SSH config sync switches to agent.toml `[ssh_config_sync]`.
  // The agent applies the fragment on its next plan sync (no restart needed).
  const saveSsh = async () => {
    setSshSaving(true);
    try {
      await invoke('set_ssh_config_sync', { enabled: sshEnabled, manageInclude: sshInclude });
      setConfig(config ? { ...config, ssh_config_sync_enabled: sshEnabled, ssh_config_sync_manage_include: sshInclude } : config);
      notify({ text: text.sshSaved });
      void loadSshStatus();
    } catch (error) {
      notify({ text: `${text.sshFailed}${String(error)}`, error: true });
    } finally { setSshSaving(false); }
  };
  // ---- P1 save handlers (each writes one area of agent.toml) ----
  // Validation runs before the IPC so a bad value never reaches the file; the
  // backend/SSH precedent: optimistic, revert-free (inputs keep the user's
  // text on failure) with the error surfaced in the banner.
  const saveDirect = async () => {
    const port = Number(dcPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      notify({ text: text.dcInvalidPort, error: true });
      return;
    }
    setDcSaving(true);
    try {
      await invoke('set_direct_connect', { enabled: dcEnabled, listenPort: port, lanDiscovery: dcLan });
      setConfig(config ? { ...config, direct_connect_enabled: dcEnabled, direct_connect_listen_port: port, direct_connect_lan_discovery: dcLan } : config);
      notify({ text: text.saved });
    } catch (error) {
      notify({ text: `${text.saveFailed}${String(error)}`, error: true });
    } finally { setDcSaving(false); }
  };
  const saveEgress = async () => {
    const split = (value: string) => value.split(',').map((name) => name.trim()).filter(Boolean);
    setEgressSaving(true);
    try {
      await invoke('set_egress', { activeBackup: split(egressActive), metered: split(egressMetered) });
      setConfig(config ? { ...config, egress_active_backup: split(egressActive), egress_metered: split(egressMetered) } : config);
      notify({ text: text.saved });
    } catch (error) {
      notify({ text: `${text.saveFailed}${String(error)}`, error: true });
    } finally { setEgressSaving(false); }
  };
  const saveMcp = async () => {
    const port = Number(mcpPort);
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      notify({ text: `${text.mcpPort}: 0–65535`, error: true });
      return;
    }
    setMcpSaving(true);
    try {
      await invoke('set_mcp', { enabled: mcpEnabled, port });
      try { setMcpStatus(await invoke('get_mcp_status')); } catch { /* refreshed on next poll */ }
      setConfig(config ? { ...config, mcp_enabled: mcpEnabled, mcp_port: port } : config);
      notify({ text: text.saved });
    } catch (error) {
      notify({ text: `${text.saveFailed}${String(error)}`, error: true });
    } finally { setMcpSaving(false); }
  };
  const saveUpgrade = async () => {
    const secs = Number(upgradeInterval);
    if (!Number.isInteger(secs) || secs < 1) {
      notify({ text: text.upgradeInvalidInterval, error: true });
      return;
    }
    // Same rule the agent applies at load (validate_upgrade_proxy): only an
    // absolute http:// URL with a host, or empty to clear (env fallback).
    const proxy = upgradeProxy.trim();
    if (proxy && !/^https?:\/\/[^/\s]+/i.test(proxy)) {
      notify({ text: text.upgradeInvalidProxy, error: true });
      return;
    }
    setUpgradeSaving(true);
    try {
      await invoke('set_upgrade', { enabled: upgradeEnabled, checkIntervalSecs: secs, proxy });
      setConfig(config ? { ...config, upgrade_enabled: upgradeEnabled, upgrade_check_interval_secs: secs, upgrade_proxy: proxy || null } : config);
      notify({ text: text.saved });
    } catch (error) {
      notify({ text: `${text.saveFailed}${String(error)}`, error: true });
    } finally { setUpgradeSaving(false); }
  };
  const saveTrayCfg = async () => {
    setTraySaving(true);
    try {
      await invoke('set_tray', { notifications: trayNotify, statusNotifierItem: traySni });
      setConfig(config ? { ...config, tray_notifications: trayNotify, tray_status_notifier_item: traySni } : config);
      notify({ text: text.saved });
    } catch (error) {
      notify({ text: `${text.saveFailed}${String(error)}`, error: true });
    } finally { setTraySaving(false); }
  };
  const changeLang = async (value: Lang) => {
    localStorage.setItem('meshlet-lang', value); try { await invoke('set_tray_lang', { lang: value }); } catch { /* UI still reloads in requested language */ } location.reload();
  };
  const copy = async (value: string) => {
    const str = value; if (!str || str === '—') return;
    try { await navigator.clipboard.writeText(str); setCopyToast(text.copied); }
    catch { setCopyToast(text.copyFailed); }
    window.setTimeout(() => setCopyToast(''), 1300);
  };
  const updateDraft = (index: number, patch: Partial<ServiceDraft>) => {
    setServiceDrafts((prev) => prev.map((item, i) => i === index ? { ...item, ...patch } : item));
  };
  const guardAction = async (clear: boolean) => {
    if (!clear && newPassword.length < 4) { notify({ text: text.guardMinLen, error: true }); return; }
    try {
      if (clear) await invoke('clear_exit_guard', { current: guardSet ? currentPassword : null });
      else await invoke('set_exit_guard', { current: guardSet ? currentPassword : null, new: newPassword });
      setCurrentPassword(''); setNewPassword(''); setGuardSet(clear ? false : true);
      notify({ text: clear ? text.guardClearOk : guardSet ? text.guardChangeOk : text.guardSetOk });
    } catch (error) { notify({ text: `${text.guardFailed}${String(error)}`, error: true }); }
  };

  // The tray computes the tier; `offline` is the honest fallback before the
  // first status arrives.
  const statusTier: StatusTier = status?.tier ?? 'offline';
  const ifaceList = diag?.interfaces ?? [];
  const wgIfaces = ifaceList.filter((i) => /^(wg-meshlet|meshlet|wg-mlt)/i.test(i.name.trim()));
  const wgIf = wgIfaces.find((i) => i.ipv4);
  const tunnelUp = wgIfaces.some((i) => /^(up|connected)$/i.test(i.state.trim()));
  const groups = useMemo(() => ['connection', 'diagnostics', 'config', 'service'].map((group) => ({ group, items: commands.filter((cmd) => cmd.group === group) })).filter((g) => g.items.length), [commands]);
  const selfVersion = versions?.self_version;
  // `get_versions` returns `null` when no snapshot exists — distinct from a
  // snapshot that exists but reports no version. The version board used to
  // collapse both into "show an em dash", so a missing file, a wrong directory and
  // a genuinely absent report all looked identical and nothing was diagnosable.
  // Say which one it is, and point at the source so the next reader can check.
  // A snapshot whose `self_version` differs from this binary describes a build the
  // machine no longer runs, so every comparison drawn from it is suspect. Without
  // this the card could show "current 20261210" next to "highest 20261207" and
  // present a contradiction as fact.
  const snapshotStale = !!buildInfo && !!versions?.self_version
    && versions.self_version !== buildInfo.version;
  const versionHint = versions
    ? null
    : readError
      ? text.verReadFailed
      : text.verNoSnapshot;
  const versionRows = selfVersion ? [{ name: versions?.server_version ? text.verServer : '', version: versions?.server_version, outdated: !!versions?.server_outdated }, { name: versions?.self_name ? `${text.verSelf} · ${versions.self_name}` : text.verSelf, version: selfVersion, outdated: !!versions?.self_outdated }, ...(versions?.peers ?? []).map((p) => ({ name: p.name, version: p.agent_version, outdated: p.outdated }))].filter((row) => row.name) : [];
  const outdated = versionRows.filter((row) => row.version && row.outdated).length;
  const directCount = direct.filter((p) => p.mode === 'p2p_direct' || p.mode === 'direct').length;
  const pendingCount = direct.filter((p) => p.mode === 'direct_pending').length;
  const input = (key: keyof typeof form, label: string, placeholder = '') => <div className="row"><label htmlFor={key}>{label}</label><input id={key} type="text" placeholder={placeholder} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })}/></div>;
  const sourceSocket = status?.source === 'socket';
  const badge = sourceSocket ? text.agentRunning : text.agentStopped;
  const startAgent = () => {
    setStartAgentMsg(null);
    void invoke('start_agent_service').then(
      (msg) => {
        setStartAgentMsg(msg);
        void invoke('get_status').then(setStatus).catch(() => undefined);
      },
      (err: unknown) => setStartAgentMsg(String(err)),
    );
  };

  return <>
    <header className="settings-top"><svg width="22" height="22" viewBox="0 0 32 32" fill="none" aria-hidden="true"><path d="M16 3 L27 9.5 V22.5 L16 29 L5 22.5 V9.5 Z" stroke="#C97B2E" strokeWidth="2.6" strokeLinejoin="round"/><path d="M16 16 L16 8 M16 16 L9 20 M16 16 L23 20" stroke="#C97B2E" strokeWidth="1.6" strokeLinecap="round" opacity=".85"/><circle cx="16" cy="16" r="3" fill="#0F6E56"/></svg><strong>{text.title}</strong><span className={`source${sourceSocket ? ' socket' : ''}`} title={sourceSocket ? text.sourceSocket : text.sourceFiles}>{badge}</span><button type="button" className="btn btn-mini" onClick={() => void invoke('dismiss_window').catch(console.error)}>{text.close}</button></header>
    <nav className="tabs" aria-label={lang === 'zh' ? '设置分类' : 'Settings sections'}>{(['conn', 'direct', 'svc', 'diag', 'cmd', 'gen'] as Zone[]).map((key) => <button key={key} className={`tab${zone === key ? ' active' : ''}`} onClick={() => activate(key)}><Icon>{key === 'conn' ? <><path d="M3 12a7 7 0 0 1 14 0"/><circle cx="10" cy="12" r="3"/></> : key === 'direct' ? <><path d="M3 14 8 9l3 3 6-6"/><path d="M13 6h4v4"/></> : key === 'svc' ? <><rect x="2.5" y="3" width="15" height="5" rx="1.5"/><rect x="2.5" y="11" width="15" height="5" rx="1.5"/><path d="M5 5.5h.01M5 13.5h.01"/></> : key === 'diag' ? <path d="M3 10h3l2-5 4 10 2-5h3"/> : key === 'cmd' ? <><rect x="2.5" y="3.5" width="15" height="13" rx="2"/><path d="M5.5 8h3M5.5 12h6"/></> : <><circle cx="10" cy="10" r="2.5"/><path d="M10 2.5v2M10 15.5v2M2.5 10h2M15.5 10h2M4.7 4.7l1.4 1.4M13.9 13.9l1.4 1.4M15.3 4.7l-1.4 1.4M6.1 13.9l-1.4 1.4"/></>}</Icon><span>{text.tabs[key]}</span></button>)}</nav>

    {zone === 'conn' && <section className="zone"><div className="card"><div className="row"><span className={`status-dot ${statusTier}`}/><span>{ipcReady ? (status?.details?.length ? statusDetailText(lang, 'state', status.details.find((d) => d.key === 'state')?.value ?? status.state) : status?.tooltip || status?.state || text.statusUnknown) : text.ipcMissing}</span></div>{ipcReady && status?.details?.length ? <div className="status-details">{status.details.filter((d) => d.key !== 'state').map((d, i) => <div className="status-detail" key={`${d.key}-${i}`}><span className="k">{statusDetailLabel(lang, d.key)}</span><span className={`v${d.ok === false ? ' bad' : d.ok === true ? ' good' : ''}`}>{statusDetailText(lang, d.key, d.value)}</span></div>)}</div> : null}{status && !status.agent_running && <div className="row"><span className="muted">{text.agentStopped}</span><button type="button" className="btn btn-mini" onClick={startAgent}>{text.startAgent}</button>{startAgentMsg && <span className="muted">{startAgentMsg}</span>}</div>}<KV label={text.tunnelState} value={wgIfaces.length ? tunnelUp ? 'up (interface present)' : 'down (no interface)' : '—'}/><KV label={text.overlayIp} value={wgIf ? `${wgIf.ipv4}${wgIf.prefix != null ? `/${wgIf.prefix}` : ''}` : '—'}/><div className="row"><label htmlFor="channel">{text.channel}</label><select id="channel" value={channel || defaultChannel} onChange={(e) => void changeChannel(e.target.value)}>{Array.from(new Set([...releaseChannels, channel || defaultChannel].filter(Boolean))).map((c) => <option key={c} value={c}>{c}</option>)}</select></div><div className="row"><label htmlFor="backend">{text.wgBackend}</label><select id="backend" value={backendChoice} onChange={(e) => setBackendChoice(e.target.value)}><option value="service">{text.backendService}</option><option value="nt">{text.backendNt}</option>{platform === 'macos' && <option value="mac-boringtun">{text.backendMacBoringtun}</option>}</select><button className="btn-mini" disabled={backendSaving || backendChoice === tunnelBackend} onClick={() => void saveBackend()}>{text.save}</button></div>{backendChoice && backendChoice !== tunnelBackend && <p className="muted">{text.backendRestartHint}</p>}<KV label={text.verCurrent} value={buildInfo?.version || versions?.self_version || '—'}/><KV label={text.serverVer} value={versions?.server_version || '' || '—'}/><KV label={text.latestVer} value={versions?.latest_version || '' || '—'}/>{buildInfo?.compiled_at && <KV label={text.compiledAt} value={buildInfo.compiled_at}/>}{buildInfo?.compiler && <KV label={text.compiler} value={buildInfo.compiler}/>}</div>{!channel && defaultChannel && <p className="muted">{text.channelBuildDefault.replace('{channel}', defaultChannel)}</p>}
      <h2>{text.verTitle}</h2><div className="card">{snapshotStale && <p className="error-text">{text.verStale}</p>}{versionHint ? <div className={readError ? 'error-text' : 'muted'}>{versionHint}</div> : !selfVersion ? <div className="muted">{text.verNoData}</div> : <><div className={`ver-summary${outdated ? ' warn' : ''}`}>{outdated ? text.verSummary.replace('{outdated}', String(outdated)) : text.verSummaryOk}</div><table><thead><tr>{text.verCols.map((col) => <th key={col}>{col}</th>)}</tr></thead><tbody>{versionRows.map((row, i) => <tr key={`${row.name}-${i}`} className={row.outdated ? 'ver-outdated-row' : ''}><td><CopyValue value={row.name} onCopy={copy} hint={text.copyHint}/></td><td className={row.outdated ? 'ver-outdated' : ''}>{version(row.version, text)}</td><td>{row.version ? row.outdated ? <span className="ver-outdated">{text.verOutdated}</span> : <span className="ver-latest">{text.verLatest}</span> : <span className="ver-unknown">{text.verUnknown}</span>}</td></tr>)}</tbody></table><p className="ver-hint">{text.verHint}</p></>}</div>
      <h2>{text.hubCfg}</h2><div className="card">{input('serverUrl', text.server, 'https://meshlet.cuihairu.site')}{input('deviceName', text.device)}{input('hubEndpoint', text.hub)}<div className="row"><button className="btn btn-primary" onClick={() => void save()}>{text.save}</button></div>{message && <MessageBox message={message}/>}</div>
      <h2 id="peers-anchor">{text.peers}</h2>
      <div className="card">
        {readError && <div className="error-text">{readError}</div>}
        {peerError && <div className="error-text">{text.readFailed}{peerError}</div>}
        {peerError && peerSnapshot && <p className="muted">{lang === 'zh' ? '显示上次成功读取的数据' : 'Showing last successful reading'} · {new Date(peerSnapshot.collected_at_secs * 1000).toLocaleString()}</p>}
        {!peerError && peerSnapshot?.peers.length === 0 && <div className="muted">{text.noPeers}</div>}
        {!peerError && !peerSnapshot && ipcReady && <div className="muted">{lang === 'zh' ? '正在读取对等节点…' : 'Reading peers…'}</div>}
        {[...(peerSnapshot?.peers ?? [])].sort((a, b) => b.last_handshake - a.last_handshake).map((peer, i) => <div key={`${peer.endpoint}-${i}`} className="peer-card"><div className="peer-header"><span className={`peer-dot ${peer.connected ? 'on' : 'off'}`}/><span>{peer.endpoint || '—'}</span></div><div className="peer-detail">{peer.allowed_ips} · {peer.public_key}</div><div className="peer-detail">{text.lastHandshake}: {time(peer.last_handshake, lang, text)} · ↓{bytes(peer.rx_bytes)} ↑{bytes(peer.tx_bytes)}</div></div>)}
      </div></section>}

    {zone === 'direct' && <section className="zone"><h2>{text.directTitle}</h2><div className="card">{direct.length === 0 ? <><div className="muted">{text.noDirect}</div><p className="direct-hint">{text.directHint}</p></> : <><p className="direct-summary">{text.directSummary.replace('{total}', String(direct.length)).replace('{direct}', String(directCount)).replace('{pending}', String(pendingCount))}</p><table><thead><tr>{text.directCols.map((col) => <th key={col}>{col}</th>)}</tr></thead><tbody>{[...direct].sort((a, b) => Number(b.last_handshake_at ?? 0) - Number(a.last_handshake_at ?? 0)).flatMap((peer, i) => {
      const host = peer.host_info;
      const allServices = host?.services ?? [];
      const allowedServices = allServices.filter((svc) => ipAllowed(svc.allow_ips, wgIf?.ipv4));
      const blocked = allServices.length - allowedServices.length;
      const key = `${peer.device_id}-${peer.virtual_ipv4}-${i}`;
      const expanded = expandedPeer === key;
      const rows: React.ReactNode[] = [<tr key={key}>
        <td><CopyValue value={peer.name} onCopy={copy} hint={text.copyHint}/></td>
        <td><CopyValue value={peer.virtual_ipv4} onCopy={copy} hint={text.copyHint}/></td>
        <td><CopyValue value={peer.endpoint} onCopy={copy} hint={text.copyHint}/></td>
        <td><span className={peer.mode === 'direct' || peer.mode === 'p2p_direct' ? 'mode-direct' : peer.mode === 'direct_pending' ? 'mode-pending' : 'mode-relay'}>{mode(peer.mode, text)}</span></td>
        <td>{peer.rtt_ms == null ? '—' : `${peer.rtt_ms} ms`} <span className="muted">({rttReason(peer.rtt_source, text)})</span></td>
        <td title={text.handshakeHint}>{peer.last_handshake_at == null && (peer.mode === 'hub_relay' || peer.mode === 'relay') ? text.relayedHandshake : time(peer.last_handshake_at, lang, text)}</td>
        <td>{host ? <>{host.os || text.svcOsUnknown}{host.os_version && <div className="muted">{host.os_version}</div>}</> : '—'}</td>
        <td>{host ? <button type="button" className={`svc-count${expanded ? ' open' : ''}`} aria-expanded={expanded} title={text.svcCountHint} onClick={() => setExpandedPeer(expanded ? null : key)}>{allowedServices.length}{blocked > 0 && <span className="svc-lock" title={text.svcNoPeerAccess}>🔒</span>}</button> : '—'}</td>
      </tr>];
      if (expanded) rows.push(<tr key={`${key}-svc`} className="svc-expand-row"><td colSpan={text.directCols.length}>
        <div className="svc-expand-body">
          <div className="svc-expand-head"><span>{text.svcExpandTitle.replace('{name}', peer.name)}</span><button type="button" className="btn-mini" onClick={() => activate('svc')}>{text.svcOpenLocal}</button></div>
          {allowedServices.length === 0 ? <div className="muted">{text.svcExpandEmpty}{blocked > 0 && <> · {text.svcExpandBlocked.replace('{n}', String(blocked))}</>}</div> : <div className="svc-expand-list">
            {allowedServices.map((svc, j) => {
              const kind = svc.launch || inferLaunch(svc.name, svc.port);
              return <button type="button" key={`${svc.name}-${svc.port}-${j}`} className="svc-chip" title={`${svc.name} · ${svc.protocol.toUpperCase()} ${svc.port} · ${launchLabel(kind, text)}`} onClick={() => void openPeerService(peer.name, peer.virtual_ipv4, svc)}>{serviceGlyph(svc.launch, svc.name, svc.port)}<span className="svc-chip-meta">{svc.protocol.toUpperCase()} {svc.port}</span><span className="svc-chip-kind">{launchLabel(kind, text)}</span></button>;
            })}
            {blocked > 0 && <span className="muted svc-blocked-note">🔒 {text.svcExpandBlocked.replace('{n}', String(blocked))}</span>}
          </div>}
        </div>
      </td></tr>);
      return rows;
    })}</tbody></table><p className="direct-hint">{text.directHint}</p></>}</div></section>}

    {zone === 'svc' && <section className="zone"><h2>{text.svcTitle}</h2>
      <div className="card">
        <KV label={text.svcHost} value={hostInfo ? `${hostInfo.os || text.svcOsUnknown}${hostInfo.os_version ? ` · ${hostInfo.os_version}` : ''}` : '—'}/>
        <KV label={text.svcReported} value={hostInfo?.reported_at_ms ? new Date(hostInfo.reported_at_ms).toLocaleString() : text.svcNeverReported}/>
        <p className="muted">{text.svcHint}</p>
      </div>
      <div className="card">
        {svcError && <div className="error-text">{svcError}</div>}
        {serviceDrafts.length === 0 && <div className="muted">{text.svcNoServices}</div>}
        {serviceDrafts.map((svc, i) => <div className="svc-row" key={`${svc.port}-${svc.name}`}>
          <input type="checkbox" role="switch" checked={svc.enabled} aria-label={`${text.svcEnable} ${svc.name}`} title={text.svcEnable} onChange={(e) => updateDraft(i, { enabled: e.target.checked })}/>
          <span className="svc-name">{svc.name}</span>
          <span className="svc-port mono">{svc.protocol.toUpperCase()} {svc.port}</span>
          <span className="muted svc-launch">{svc.launch === 'ssh' ? text.svcLaunchSsh : svc.launch === 'rdp' ? text.svcLaunchRdp : svc.launch === 'http' ? text.svcLaunchHttp : svc.launch === 'copy' ? text.svcLaunchCopy : text.svcLaunchAuto}</span>
          <input type="text" className="svc-ips" value={svc.allow_ips} placeholder={text.svcAllowPlaceholder} onChange={(e) => updateDraft(i, { allow_ips: e.target.value })}/>
          <span className={`svc-badge ${svc.advertised ? 'ok' : svc.listening ? 'warn' : 'off'}`}>{svc.advertised ? text.svcAdvertised : svc.listening ? text.svcListeningOn : text.svcNotListening}</span>
        </div>)}
        <div className="row svc-actions"><button type="button" className="btn btn-ghost" onClick={() => void loadHostInfo()}>{text.svcRediscover}</button><button type="button" className="btn btn-primary" disabled={svcSaving} onClick={() => void saveServices()}>{text.svcSave}</button></div>
        {message && <MessageBox message={message}/>}
      </div>
    </section>}

    {zone === 'diag' && <section className="zone"><h2 id="doctor-anchor">{text.doctorTitle}</h2><div className="card">{doctor ? <><div className="row"><span className={`status-dot ${doctor.healthy ? 'online' : 'error'}`}/><span>{doctor.healthy ? text.doctorHealthy : text.doctorDegraded}</span></div><div className="muted">{text.doctorSummary.replace('{dp}', doctor.data_plane_reachable ? 'up' : 'down').replace('{stats}', doctor.stats_handle_available ? 'ok' : 'unavailable').replace('{checks}', String(doctor.counters.checks_total)).replace('{trips}', String(doctor.counters.circuit_breaker_trips))}</div>{doctor.diagnostics.map((d, i) => <div className="doctor-row" key={`${d.code}-${i}`}><div className="row"><span className={`doctor-sev sev-${d.severity}`}>{d.severity}</span><span className="mono">{d.code}</span><span>{d.title}</span>{d.repair?.auto_repairable && <button type="button" className="btn-mini" disabled={repairing === d.code} onClick={() => void runRepair(d.code)}>{text.doctorRepair}</button>}</div>{Object.entries(d.evidence || {}).map(([k, v]) => <div className="muted mono" key={k}>{k}: {v}</div>)}{d.repair && <div className="muted">{d.repair.description}</div>}</div>)}</> : <div className="msg pending">{text.doctorLoading}</div>}{doctorMsg && <div className="msg pending" role="status">{doctorMsg}</div>}</div></section>}
    {zone === 'diag' && <section className="zone">{diagMessage && <div className={`msg ${diagFailed ? 'err' : 'pending'}`} role="status">{diagMessage}</div>}{diag ? <><h2 id="routes-anchor">{text.routes}</h2><div className="card"><pre>{diag.route_table?.length ? diag.route_table.join('\n') : text.notCollected}</pre></div><h2 id="ifaces-anchor">{text.ifaces}</h2><div className="card"><table><thead><tr>{text.diagCols.map((col) => <th key={col}>{col}</th>)}</tr></thead><tbody>{ifaceList.length ? ifaceList.map((item, i) => <tr key={`${item.name}-${i}`}><td className="mono">{item.name || '—'}</td><td className="mono">{item.ipv4 ? `${item.ipv4}${item.prefix != null ? `/${item.prefix}` : ''}` : '—'}</td><td>{item.state || '—'}</td><td>{item.mtu ?? '?'}</td><td>{item.description || '—' || '—'}</td></tr>) : <tr><td colSpan={5} className="muted">{text.notCollected}</td></tr>}</tbody></table></div><h2 id="wg-anchor">{text.wg}</h2><div className="card"><table><thead><tr>{text.wgCols.map((col) => <th key={col}>{col}</th>)}</tr></thead><tbody>{diag.wg?.length ? diag.wg.map((peer, i) => <tr key={`${peer.endpoint}-${i}`}><td className="mono">{peer.endpoint || '—' || '—'}</td><td className="mono">{peer.allowed_ips || '—' || '—'}</td><td>{time(peer.last_handshake, lang, text)}</td><td className="mono">↓{bytes(peer.rx_bytes)} ↑{bytes(peer.tx_bytes)}</td></tr>) : <tr><td colSpan={4} className="muted">{text.noPeersWg}</td></tr>}</tbody></table></div></> : <div className="msg pending">{text.diagLoading}</div>}</section>}

    {zone === 'cmd' && <section className="zone">{readError && <div className="error-text">{readError}</div>}{groups.map(({ group, items }) => <div className="cmd-group" key={group}><h2>{text.groupLabels[group as keyof typeof text.groupLabels] ?? group}</h2><div className="card">{items.map((cmd) => { const args = cmd.args?.join(' ') ?? ''; const line = `meshlet ${cmd.name}${args ? ` ${args}` : ''}`; return <div className="cmd-row" key={cmd.name}><span className="cmd-name">{cmd.name}{args ? ` ${args}` : ''}</span><span className="cmd-summary">{cmd.summary}</span><button className="btn-mini" onClick={() => void copy(line)}>{text.copy}</button></div>; })}</div></div>)}</section>}

    {zone === 'gen' && <section className="zone"><div className="card">{platform === 'windows' && <div className="row"><label htmlFor="autostart">{text.autostart}</label><input id="autostart" type="checkbox" role="switch" checked={autostart} onChange={(e) => void changeAutostart(e.target.checked)}/></div>}<div className="row"><label htmlFor="animToggle">{text.anim}</label><input id="animToggle" type="checkbox" role="switch" checked={animations} onChange={(e) => { setAnimations(e.target.checked); localStorage.setItem('meshlet-anim', e.target.checked ? 'on' : 'off'); }}/></div><div className="row"><label htmlFor="langSel">{text.lang}</label><select id="langSel" value={lang} onChange={(e) => void changeLang(e.target.value as Lang)}><option value="zh">中文</option><option value="en">English</option></select></div><div className="row"><button className="btn btn-ghost" onClick={() => void invoke('open_log_dir').catch((e) => notify({ text: `${text.logDirFailed}${String(e)}`, error: true }))}>{text.logDir}</button></div></div>
      <h2>{text.sshH2}</h2><div className="card">
        <div className="row"><label htmlFor="ssh-enabled">{text.sshEnabled}</label><input id="ssh-enabled" type="checkbox" role="switch" checked={sshEnabled} onChange={(e) => setSshEnabled(e.target.checked)}/></div>
        <div className="row"><label htmlFor="ssh-include">{text.sshInclude}</label><input id="ssh-include" type="checkbox" role="switch" checked={sshInclude} onChange={(e) => setSshInclude(e.target.checked)} disabled={!sshEnabled}/></div>
        <p className="muted">{text.sshHint}</p>
        {sshStatus ? <>
          <KV label={text.sshStatusInclude} value={includeStateLabel(sshStatus.include_state, sshStatus.enabled, text)}/>
          <KV label={text.sshFragment} value={sshStatus.fragment_path || '—'}/>
          <KV label={text.sshHosts} value={String(sshStatus.host_count)}/>
          {sshStatus.last_error && <div className="error-text">{sshStatus.last_error}</div>}
        </> : <div className="muted">{text.sshStatusNone}</div>}
        <div className="row"><button className="btn btn-primary" disabled={sshSaving} onClick={() => void saveSsh()}>{text.save}</button></div>
        {message && <MessageBox message={message}/>}
      </div>
      <h2>{text.mcpH2}</h2><div className="card">
        <div className="row"><label htmlFor="mcp-enabled">{text.mcpEnabled}</label><input id="mcp-enabled" type="checkbox" role="switch" checked={mcpEnabled} onChange={(e) => setMcpEnabled(e.target.checked)}/></div>
        <div className="row"><label htmlFor="mcp-port">{text.mcpPort}</label><input id="mcp-port" type="number" min={0} max={65535} value={mcpPort} onChange={(e) => setMcpPort(e.target.value)}/></div>
        <p className="muted">{text.mcpHint}</p>
        <div className="row"><button className="btn btn-primary" disabled={mcpSaving} onClick={() => void saveMcp()}>{text.save}</button></div>
        {mcpStatus && <div className="mcp-status">
          <div className="row"><span className={`status-dot ${mcpStatus.running ? 'online' : 'error'}`}/><span>{mcpStatus.running ? text.mcpRunning : text.mcpStopped}</span></div>
          <KV label={text.mcpListen} value={mcpStatus.running ? `${mcpStatus.listen_ip}:${mcpStatus.port ?? '—'}` : '—'}/>
          <KV label={text.mcpEndpoint} value={mcpStatus.url ?? '—'}/>
          <KV label={text.mcpPid} value={mcpStatus.pid != null ? String(mcpStatus.pid) : '—'}/>
          <KV label={text.mcpConfiguredPort} value={mcpStatus.configured_enabled ? (mcpStatus.configured_port === 0 ? text.mcpRandomPort : String(mcpStatus.configured_port)) : '—'}/>
          {!mcpStatus.running && <p className="muted">{mcpStatus.reason === 'disabled' ? text.mcpReasonDisabled : mcpStatus.reason === 'not_restarted' ? text.mcpReasonNotRestarted : mcpStatus.reason === 'port_not_listening' ? text.mcpReasonPortNotListening : ''}</p>}
        </div>}
        {message && <MessageBox message={message}/>}
      </div>
      <h2>{text.upgradeH2}</h2><div className="card">
        <div className="row"><label htmlFor="upgrade-enabled">{text.upgradeEnabled}</label><input id="upgrade-enabled" type="checkbox" role="switch" checked={upgradeEnabled} onChange={(e) => setUpgradeEnabled(e.target.checked)}/></div>
        <div className="row"><label htmlFor="upgrade-interval">{text.upgradeInterval}</label><input id="upgrade-interval" type="number" min={1} value={upgradeInterval} onChange={(e) => setUpgradeInterval(e.target.value)}/></div>
        <div className="row"><label htmlFor="upgrade-proxy">{text.upgradeProxy}</label><input id="upgrade-proxy" type="text" placeholder="http://127.0.0.1:7897" value={upgradeProxy} onChange={(e) => setUpgradeProxy(e.target.value)}/></div>
        <p className="muted">{text.upgradeProxyHint}</p>
        <p className="muted">{text.upgradeHint}</p>
        <div className="row"><button className="btn btn-primary" disabled={upgradeSaving} onClick={() => void saveUpgrade()}>{text.save}</button></div>
        {message && <MessageBox message={message}/>}
      </div>
      <h2>{text.dcH2}</h2><div className="card">
        <div className="row"><label htmlFor="dc-enabled">{text.dcEnabled}</label><input id="dc-enabled" type="checkbox" role="switch" checked={dcEnabled} onChange={(e) => setDcEnabled(e.target.checked)}/></div>
        <div className="row"><label htmlFor="dc-port">{text.dcPort}</label><input id="dc-port" type="number" min={1} max={65535} value={dcPort} onChange={(e) => setDcPort(e.target.value)}/></div>
        <div className="row"><label htmlFor="dc-lan">{text.dcLan}</label><input id="dc-lan" type="checkbox" role="switch" checked={dcLan} onChange={(e) => setDcLan(e.target.checked)}/></div>
        <p className="muted">{text.dcHint}</p>
        <div className="row"><button className="btn btn-primary" disabled={dcSaving} onClick={() => void saveDirect()}>{text.save}</button></div>
        {message && <MessageBox message={message}/>}
      </div>
      <h2>{text.egressH2}</h2><div className="card">
        <div className="row"><label htmlFor="egress-active">{text.egressActive}</label><input id="egress-active" type="text" placeholder="WLAN, Ethernet" value={egressActive} onChange={(e) => setEgressActive(e.target.value)}/></div>
        <div className="row"><label htmlFor="egress-metered">{text.egressMetered}</label><input id="egress-metered" type="text" placeholder="Ethernet" value={egressMetered} onChange={(e) => setEgressMetered(e.target.value)}/></div>
        <p className="muted">{text.egressHint}</p>
        <div className="row"><button className="btn btn-primary" disabled={egressSaving} onClick={() => void saveEgress()}>{text.save}</button></div>
        {message && <MessageBox message={message}/>}
      </div>
      {platform === 'linux' && <><h2>{text.trayH2}</h2><div className="card">
        <div className="row"><label htmlFor="tray-notify">{text.trayNotify}</label><input id="tray-notify" type="checkbox" role="switch" checked={trayNotify} onChange={(e) => setTrayNotify(e.target.checked)}/></div>
        <div className="row"><label htmlFor="tray-sni">{text.traySni}</label><input id="tray-sni" type="checkbox" role="switch" checked={traySni} onChange={(e) => setTraySni(e.target.checked)}/></div>
        <p className="muted">{text.trayHint}</p>
        <div className="row"><button className="btn btn-primary" disabled={traySaving} onClick={() => void saveTrayCfg()}>{text.save}</button></div>
        {message && <MessageBox message={message}/>}
      </div></>}
      <h2>{text.guardH2}</h2><div className="card"><KV label={text.guard} value={guardSet ? text.guardOn : text.guardOff}/>{guardSet && <PasswordRow id="current-password" label={text.guardCurrent} value={currentPassword} onChange={setCurrentPassword}/>}<PasswordRow id="new-password" label={text.guardNew} value={newPassword} onChange={setNewPassword}/><div className="row"><button className="btn btn-primary" onClick={() => void guardAction(false)}>{guardSet ? text.guardChangeBtn : text.guardSetBtn}</button><button className="btn btn-ghost" onClick={() => void guardAction(true)}>{text.guardClearBtn}</button></div>{message && <MessageBox message={message}/>}</div></section>}
    {copyToast && <div className="copy-toast show">{copyToast}</div>}
  </>;
}

type ServiceDraft = {
  name: string;
  port: string;
  protocol: string;
  launch: string;
  enabled: boolean;
  /** Comma-separated IPv4 or CIDR list; empty = any mesh peer. */
  allow_ips: string;
  listening: boolean;
  advertised: boolean;
};

function draftsFromView(services: ServicePublishView[]): ServiceDraft[] {
  return services.map((s) => ({
    name: s.name,
    port: String(s.port),
    protocol: s.protocol,
    launch: s.launch,
    enabled: s.enabled,
    allow_ips: (s.allow_ips ?? []).join(', '),
    listening: s.listening,
    advertised: s.advertised,
  }));
}

/** Validate drafts with the same rules as the agent and the Tauri command. */
function draftsToView(drafts: ServiceDraft[]): ServicePublishView[] {
  return drafts.map((d) => {
    const name = d.name.trim();
    if (!name || name.length > 64) throw new Error('service name must be 1..=64 characters');
    const port = Number(d.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`service ${name}: port must be 1..=65535`);
    }
    const protocol = d.protocol || 'tcp';
    if (protocol !== 'tcp') throw new Error(`service ${name}: only tcp is supported`);
    const launch = d.launch;
    if (!['', 'ssh', 'rdp', 'http', 'copy'].includes(launch)) {
      throw new Error(`service ${name}: unsupported launch ${launch}`);
    }
    const allow_ips = d.allow_ips.split(',').map((s) => s.trim()).filter(Boolean);
    for (const ip of allow_ips) {
      if (!validIpOrCidr(ip)) {
        throw new Error(`service ${name}: allow_ips entry "${ip}" must be an IPv4 address or CIDR`);
      }
    }
    return { name, port, protocol, launch, enabled: d.enabled, allow_ips, listening: d.listening, advertised: d.advertised };
  });
}

function parseIpv4(value: string): number | null {
  const parts = value.trim().split('.');
  if (parts.length !== 4) return null;
  let bits = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    bits = bits * 256 + n;
  }
  return bits >>> 0;
}

function validIpOrCidr(value: string): boolean {
  const slash = value.indexOf('/');
  if (slash < 0) return parseIpv4(value) !== null;
  if (parseIpv4(value.slice(0, slash)) === null) return false;
  const prefix = Number(value.slice(slash + 1));
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= 32;
}

/** Mirror of `apps/agent/src/host_info.rs::ip_allowed`: empty = any peer. */
function ipAllowed(allowIps: string[] | undefined, clientIp: string | undefined): boolean {
  if (!allowIps?.length) return true;
  const ip = clientIp ? parseIpv4(clientIp) : null;
  if (ip === null) return false;
  return allowIps.some((entry) => {
    const text = entry.trim();
    const slash = text.indexOf('/');
    if (slash < 0) return parseIpv4(text) === ip;
    const base = parseIpv4(text.slice(0, slash));
    const prefix = Number(text.slice(slash + 1));
    if (base === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (ip & mask) === (base & mask);
  });
}

function inferLaunch(name: string, port: number): string {
  const lower = name.toLowerCase();
  if (lower.includes('ssh') || port === 22) return 'ssh';
  if (lower.includes('rdp') || lower.includes('remote desktop') || port === 3389) return 'rdp';
  if (lower.includes('http') || lower.includes('web') || [80, 443, 8080, 8443].includes(port)) return 'http';
  return 'copy';
}

/** Short, recognisable label + icon for a peer's published service. */
function serviceGlyph(launch: string, name: string, port: number): React.ReactNode {
  const kind = launch || inferLaunch(name, port);
  if (kind === 'ssh') return <><span className="svc-glyph">&gt;_</span>SSH</>;
  if (kind === 'rdp') return <><span className="svc-glyph">▣</span>RDP</>;
  if (kind === 'http') return <><span className="svc-glyph">◎</span>HTTP</>;
  return <><span className="svc-glyph">⧉</span>{name.length > 10 ? `${name.slice(0, 10)}…` : name}</>;
}

function launchLabel(kind: string, t: Texts): string {
  if (kind === 'ssh') return t.svcLaunchSsh;
  if (kind === 'rdp') return t.svcLaunchRdp;
  if (kind === 'http') return t.svcLaunchHttp;
  if (kind === 'copy') return t.svcLaunchCopy;
  return t.svcLaunchAuto;
}

function KV({ label, value }: { label: string; value: string }) { return <div className="kv"><span className="k">{label}</span><span className="v">{value}</span></div>; }
function MessageBox({ message }: { message: NonNullable<Message> }) { return <div className={`msg${message.error ? ' err' : ''}`}>{message.text}</div>; }
function PasswordRow({ id, label, value, onChange }: { id: string; label: string; value: string; onChange: (value: string) => void }) { return <div className="row"><label htmlFor={id}>{label}</label><input id={id} type="password" value={value} onChange={(e) => onChange(e.target.value)}/></div>; }
function CopyValue({ value, onCopy, hint }: { value: string; onCopy: (value: string) => void; hint: string }) {
  return value ? <span className="copy-wrap"><span className="copyable" title={hint} onDoubleClick={() => onCopy(value)}>{value}</span><button className="btn-copy" title={hint} aria-label={hint} onClick={() => onCopy(value)}>⧉</button></span> : <span className="muted">—</span>;
}
/** Direct-link mode label; an unknown mode is shown verbatim, never guessed. */
function mode(value: DirectMode | string, t: Texts): string {
  if (value === 'p2p_direct') return t.modeDirect;
  if (value === 'direct_pending') return t.modePending;
  if (value === 'hub_relay') return t.modeRelay;
  return value || '—';
}
/** Where an RTT reading came from; an unrecognised source is shown verbatim. */
function rttReason(value: string | null, t: Texts): string {
  if (!value) return t.rttNoPath;
  const map: Record<string, string> = { probe_ok: t.rttMeasured, probe_failed: t.rttProbeFailed, unprobed: t.rttUnprobed, handshake_fresh: t.rttHandshakeFresh };
  return map[value] ?? value;
}
/** `include_state` label; an unrecognised value is shown verbatim (never guessed). */
function includeStateLabel(value: string, enabled: boolean, t: Texts): string {
  if (!enabled) return t.sshIncludeOff;
  const map: Record<string, string> = { off: t.sshIncludeOff, present: t.sshIncludePresent, managed: t.sshIncludeManaged, manual_required: t.sshIncludeManual };
  return (map[value] ?? value) || '—';
}
/** Render `pkg+major.minor.commit.date` as package · commit · date. */
function version(value: string | null, t: Texts): React.ReactNode {
  if (!value) return <span className="ver-unknown">{t.verUnknown}</span>;
  const [pkg, meta] = value.split('+'); const [commit, rawDate = ''] = (meta ?? '').split('.'); const date = /^\d{8}$/.test(rawDate) ? `${rawDate.slice(0, 4)}-${rawDate.slice(4, 6)}-${rawDate.slice(6, 8)}` : null;
  return <>{pkg}{commit && <> · <span className="muted">{commit}</span></>}{date && <> · <span className="muted">{date}</span></>}</>;
}
