import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { invoke } from '../shared/tauri';
import { currentLang, dictionary } from '../shared/lang';
import {
  statusDetailLabel,
  statusDetailText,
} from '../shared/api-types';
import type {
  ConfigView,
  NetworkDiagnostics,
  PeersReport,
  StatusReport,
  StatusTier,
} from '../shared/api-types';

const texts = dictionary({
  en: {
    tiers: { online: 'Online', degraded: 'Degraded', error: 'Error', offline: 'Offline' },
    secsAgo: (s: number) => `${s}s ago`, minsAgo: (m: number) => `${m}m ago`, never: 'never',
    lastUpdate: 'Updated', noPeers: 'no peers', sourceSocket: 'agent socket', sourceFiles: 'local files',
    agentRunning: 'agent running', agentStopped: 'agent stopped', startAgent: 'Start agent',
    peerLoading: 'Reading peers…', peerReadFailed: 'Peers unavailable', peerStale: 'Showing last successful reading', wireguard: 'WireGuard',
    device: 'Device', overlay: 'Overlay IP', peers: 'Peers online', tunnel: 'Tunnel', traffic: 'Traffic', handshake: 'Hub link handshake',
    links: 'Quick links', diag: 'Diagnostics', routes: 'Routes', ifaces: 'Interfaces', wg: 'WG peers', peersLink: 'Peers', direct: 'Direct', svc: 'Services', settings: 'Open Settings', logs: 'Logs',
    tunnelUp: 'up (interface present)', tunnelDown: 'down (no interface)', ipcUnavailable: 'Tauri IPC unavailable', close: 'Close',
  },
  zh: {
    tiers: { online: '在线', degraded: '降级', error: '异常', offline: '离线' },
    secsAgo: (s: number) => `${s} 秒前`, minsAgo: (m: number) => `${m} 分钟前`, never: '从未',
    lastUpdate: '更新于', noPeers: '暂无对等节点', sourceSocket: 'agent socket', sourceFiles: '本地文件',
    agentRunning: 'agent 运行中', agentStopped: 'agent 未运行', startAgent: '拉起 agent',
    peerLoading: '正在读取对等节点…', peerReadFailed: '对等节点读取失败', peerStale: '显示上次成功读取的数据', wireguard: 'WireGuard',
    device: '设备名称', overlay: 'Overlay IP', peers: '在线节点', tunnel: '隧道状态', traffic: '累计收发', handshake: 'Hub 链路握手',
    links: '快捷入口', diag: '诊断', routes: '路由表', ifaces: '接口', wg: 'WG 对端', peersLink: '对等节点', direct: '直连', svc: '本机服务', settings: '打开设置', logs: '日志目录',
    tunnelUp: 'up（接口在位）', tunnelDown: 'down（无接口）', ipcUnavailable: 'Tauri IPC 不可用', close: '关闭',
  },
});

function bytes(value: number): string {
  const n = value;
  if (!Number.isFinite(n)) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

/** `collectedAtSecs` is Unix seconds (the peer snapshot's collection time). */
function updated(collectedAtSecs: number | undefined, t: ReturnType<typeof texts>): string {
  if (!collectedAtSecs) return '—';
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - collectedAtSecs));
  return `${t.lastUpdate} ${seconds < 3600 ? t.secsAgo(seconds) : t.minsAgo(Math.round(seconds / 60))}`;
}

function handshake(epoch: number | null, t: ReturnType<typeof texts>): string {
  if (!epoch) return t.never;
  if (Number.isFinite(epoch) && epoch > 0) {
    const seconds = Math.max(0, Math.round(Date.now() / 1000 - epoch));
    return seconds < 60 ? t.secsAgo(seconds) : t.minsAgo(Math.round(seconds / 60));
  }
  return t.never;
}

function Icon({ children }: { children: React.ReactNode }) {
  return <svg viewBox="0 0 20 20" aria-hidden="true">{children}</svg>;
}

export function Popup() {
  const t = texts(currentLang());
  const [status, setStatus] = useState<StatusReport | null>(null);
  const [config, setConfig] = useState<ConfigView | null>(null);
  const [diagnostics, setDiagnostics] = useState<NetworkDiagnostics | null>(null);
  const [peerSnapshot, setPeerSnapshot] = useState<PeersReport | null>(null);
  const [peerError, setPeerError] = useState(false);
  const [ipcReady, setIpcReady] = useState(true);
  const [startAgentMsg, setStartAgentMsg] = useState<string | null>(null);
  const peersInFlight = useRef(false);
  const dismiss = useCallback(() => {
    void invoke('dismiss_window').catch(console.error);
  }, []);
  const startAgent = useCallback(() => {
    setStartAgentMsg(null);
    void invoke('start_agent_service').then(
      (msg) => {
        setStartAgentMsg(msg);
        void invoke('get_status').then(setStatus).catch(() => undefined);
      },
      (err: unknown) => setStartAgentMsg(String(err)),
    );
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.isComposing && !event.repeat) dismiss();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [dismiss]);

  const refreshLive = useCallback(() => {
    if (peersInFlight.current) return;
    peersInFlight.current = true;
    void invoke('get_peers').then((snapshot) => {
      setPeerSnapshot(snapshot);
      setPeerError(false);
    }).catch(() => setPeerError(true))
      .finally(() => { peersInFlight.current = false; });
  }, []);
  // `get_diag` takes 10-11s (six serialized shell-outs on Windows) and this
  // popup re-runs the 30s poll plus a fresh call on every open. Without a
  // guard the popup fires overlapping snapshots and re-renders the whole
  // diagnostics block repeatedly. Same guard style as `peersInFlight`.
  const diagInFlight = useRef(false);
  const refreshDiagnostics = useCallback(() => {
    if (diagInFlight.current) return;
    diagInFlight.current = true;
    void invoke('get_diag')
      .then(setDiagnostics)
      .catch(() => setDiagnostics(null))
      .finally(() => { diagInFlight.current = false; });
  }, []);
  const refreshStatus = useCallback((next: StatusReport) => {
    setStatus(next);
    refreshLive();
  }, [refreshLive]);
  const loadInitialData = useCallback(() => {
    void invoke('get_config').then(setConfig).catch(() => undefined);
    refreshDiagnostics();
  }, [refreshDiagnostics]);

  useEffect(() => {
    let active = true;
    let timer = 0;
    const started = Date.now();
    const initialize = () => {
      const internals = (window as Window & { __TAURI_INTERNALS__?: { invoke?: unknown } }).__TAURI_INTERNALS__;
      if (internals?.invoke) {
        void invoke('get_status').then((next) => {
          if (active) {
            refreshStatus(next);
            loadInitialData();
          }
        }).catch(() => {
          if (active) setIpcReady(false);
        });
        return;
      }
      if (Date.now() - started >= 5000) {
        if (active) setIpcReady(false);
        return;
      }
      timer = window.setTimeout(initialize, 50);
    };
    initialize();
    return () => { active = false; window.clearTimeout(timer); };
  }, [loadInitialData, refreshStatus]);

  useEffect(() => {
    (window as Window & { __meshletRefresh?: (value: StatusReport) => void }).__meshletRefresh = refreshStatus;
    return () => { delete (window as Window & { __meshletRefresh?: (value: StatusReport) => void }).__meshletRefresh; };
  }, [refreshStatus]);

  useEffect(() => {
    const timer = window.setInterval(refreshDiagnostics, 30000);
    return () => window.clearInterval(timer);
  }, [refreshDiagnostics]);

  // The tray computes the tier; `offline` is the honest fallback when no status
  // has arrived yet.
  const tier: StatusTier = status?.tier ?? 'offline';
  const peers = peerSnapshot?.peers ?? [];
  const peerTooltip = peerSnapshot
    ? `${peerSnapshot.source === 'socket' ? t.sourceSocket : t.wireguard} · ${new Date(peerSnapshot.collected_at_secs * 1000).toLocaleString()}`
    : undefined;
  const online = peers.filter((peer) => peer.connected).length;
  const total = peers.length;
  const rx = peers.reduce((sum, peer) => sum + peer.rx_bytes, 0);
  const tx = peers.reduce((sum, peer) => sum + peer.tx_bytes, 0);
  const newestHandshake = peers.reduce((latest, peer) => Math.max(latest, peer.last_handshake), 0);
  const interfaces = (diagnostics?.interfaces ?? []).filter((item) => /^(wg-meshlet|meshlet|wg-mlt)/i.test(item.name.trim()));
  const wgInterface = interfaces.find((item) => item.ipv4);
  const tunnelUp = interfaces.some((item) => /^(up|connected)$/i.test(item.state.trim()));
  const sourceSocket = status?.source === 'socket';
  const goto = (zone: string) => { void invoke('open_settings_at', { zone }).catch(() => undefined); };
  const logo = useMemo(() => <svg width="20" height="20" viewBox="0 0 32 32" fill="none" aria-hidden="true"><path d="M16 3 L27 9.5 V22.5 L16 29 L5 22.5 V9.5 Z" stroke="#C97B2E" strokeWidth="2.6" strokeLinejoin="round"/><path d="M16 16 L16 8 M16 16 L9 20 M16 16 L23 20" stroke="#C97B2E" strokeWidth="1.6" strokeLinecap="round" opacity="0.85"/><circle cx="16" cy="16" r="3" fill="#0F6E56"/></svg>, []);

  return <>
    <div className="brandline">
      {logo}<strong>meshlet</strong>
      <span className={`source${sourceSocket ? ' socket' : ''}`} title={sourceSocket ? t.sourceSocket : t.sourceFiles}>
        {sourceSocket ? t.agentRunning : t.agentStopped}
      </span>
      <button type="button" className="popup-close" aria-label={t.close} title={t.close} onClick={dismiss}>
        <Icon><path d="m5 5 10 10M15 5 5 15"/></Icon>
      </button>
    </div>
    <div className={`hero ${tier}`}><div className="row"><span className="dot"/><span className="st">{t.tiers[tier]}</span><span className="sten">{texts('en').tiers[tier]}</span><span className="upd">{updated(peerSnapshot?.collected_at_secs, t)}</span></div>{ipcReady ? status?.details?.length ? <div className="status-details">{status.details.map((row, i) => <div className="status-detail" key={`${row.key}-${i}`}><span className="k">{statusDetailLabel(currentLang(), row.key)}</span><span className={`v${row.ok === false ? ' bad' : row.ok === true ? ' good' : ''}`}>{statusDetailText(currentLang(), row.key, row.value)}</span></div>)}</div> : <div className="tip">{status?.tooltip ?? ''}</div> : <div className="tip">{t.ipcUnavailable}</div>}</div>
    {status && !status.agent_running && <div className="card" style={{ marginBottom: 10, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}><span>{t.agentStopped}</span><button type="button" className="btn btn-mini" onClick={startAgent}>{t.startAgent}</button>{startAgentMsg && <span className="muted">{startAgentMsg}</span>}</div>}
    <div className="bd"><div className="grid">
      <Card label={t.device} value={config?.device_name || '—'} />
      <Card label={t.overlay} value={wgInterface ? `${wgInterface.ipv4}${wgInterface.prefix != null ? `/${wgInterface.prefix}` : ''}` : '—'} />
      <div className="card" title={peerTooltip}>
        <div className="k">{t.peers}</div>
        <div className={`v${total === 0 ? ' muted' : ''}`}>
          {total > 0 ? `${online} / ${total}` : peerError ? t.peerReadFailed : peerSnapshot ? t.noPeers : ipcReady ? t.peerLoading : '—'}
        </div>
        {peerError && peerSnapshot && <div className="k">{t.peerStale}</div>}
        {total > 0 && <div className="peerbar"><i style={{ background: '#5dcaa5', width: `${Math.round(online / total * 100)}%` }}/><i style={{ background: '#676d72', width: `${100 - Math.round(online / total * 100)}%` }}/></div>}
      </div>
      <Card label={t.tunnel} value={interfaces.length ? (tunnelUp ? t.tunnelUp : t.tunnelDown) : '—'} />
      <Card label={t.traffic} value={peerSnapshot && (!peerError || total > 0) ? `↓${bytes(rx)} ↑${bytes(tx)}` : '—'} />
      <Card label={t.handshake} value={peerSnapshot && (!peerError || total > 0) ? handshake(newestHandshake, t) : '—'} />
    </div>
    <div className="sec">{t.links}</div><div className="chips">
      <Chip label={t.diag} onClick={() => goto('diag')}><Icon><path d="M3 10h3l2-5 4 10 2-5h3"/></Icon></Chip>
      <Chip label={t.routes} onClick={() => goto('routes')}><Icon><path d="M3 5h14M3 10h9M3 15h11"/><circle cx="16" cy="10" r="1.5"/></Icon></Chip>
      <Chip label={t.ifaces} onClick={() => goto('ifaces')}><Icon><rect x="2.5" y="4" width="15" height="5" rx="1.5"/><rect x="2.5" y="11" width="15" height="5" rx="1.5"/><path d="M5 6.5h.01M5 13.5h.01"/></Icon></Chip>
      <Chip label={t.wg} onClick={() => goto('wg')}><Icon><circle cx="10" cy="10" r="6"/><path d="M4 10h12M10 4c2 2 2 10 0 12"/></Icon></Chip>
      <Chip label={t.peersLink} onClick={() => goto('peers')}><Icon><circle cx="6" cy="10" r="2"/><circle cx="14" cy="6" r="2"/><circle cx="14" cy="14" r="2"/><path d="M7.7 9 12.3 6.8M7.7 11l4.6 2.2"/></Icon></Chip>
      <Chip label={t.direct} onClick={() => goto('direct')}><Icon><path d="M3 14 8 9l3 3 6-6"/><path d="M13 6h4v4"/></Icon></Chip>
      <Chip label={t.svc} onClick={() => goto('svc')}><Icon><rect x="2.5" y="3" width="15" height="5" rx="1.5"/><rect x="2.5" y="11" width="15" height="5" rx="1.5"/><path d="M5 5.5h.01M5 13.5h.01"/></Icon></Chip>
    </div></div>
    <div className="ft"><button className="btn btn-primary" onClick={() => goto('conn')}>{t.settings}</button><button className="btn btn-secondary" onClick={() => void invoke('open_log_dir').catch(() => undefined)}>{t.logs}</button></div>
  </>;
}

function Card({ label, value }: { label: string; value: string }) { return <div className="card"><div className="k">{label}</div><div className="v">{value}</div></div>; }
function Chip({ label, onClick, children }: { label: string; onClick: () => void; children: React.ReactNode }) { return <button className="chip" onClick={onClick}>{children}<span>{label}</span></button>; }
