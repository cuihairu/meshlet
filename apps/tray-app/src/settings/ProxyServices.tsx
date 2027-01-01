import { useEffect, useState } from 'react';
import type { ProxyConfig, ProxyPeer, ProxyView } from '../shared/api-types';
import { dictionary, type Lang } from '../shared/lang';
import { invoke } from '../shared/tauri';
import { addSources, bindingIssue, exactIp, removeSource, selectPeer, sourceIssue, validTarget } from './serviceRules';

const t = dictionary({
  en: {
    title: 'Proxy services', add: 'Add proxy', edit: 'Edit', editing: 'Edit proxy', remove: 'Delete', confirmDelete: 'Confirm deletion',
    empty: 'Forward an address on this mesh to a fixed HTTP(S) or TCP destination.',
    admin: 'On Windows, run the tray as administrator to save changes.',
    loading: 'Reading proxies…', readFailed: 'Could not refresh proxies: ', saveFailed: 'Save failed: ',
    saved: 'Proxy settings saved', save: 'Save proxy', saving: 'Saving…', cancel: 'Cancel', copy: 'Copy address',
    name: 'Name', kind: 'Type', port: 'Entry port', target: 'Fixed target', enabled: 'Enabled', advertise: 'List in directory',
    advertiseHint: 'Hiding a service from the directory does not restrict access.',
    whitelist: 'Allowlist', all: 'All verified peers in this mesh segment', none: 'Empty allowlist · access denied to everyone',
    broaden: 'I confirm that all verified peers in this segment may access this service.',
    rules: (count: number) => `Allowlist · ${count} rule${count === 1 ? '' : 's'}`,
    sources: 'IPv4 or CIDR', addSource: 'Add', removeSource: 'Remove', pending: 'Add the addresses or clear the field before saving.',
    sourceHint: 'IPv4 and /32 bind to a device. Other CIDRs also allow future peers in that subnet.',
    noPeers: 'No peers in the current directory.', unavailable: 'Peer absent · binding retained',
    unbound: 'No binding. Select a peer or remove the rule.', reassigned: 'IP reassigned. Select the new device or remove this rule.',
    noPeer: 'Choose an IPv4 belonging to a current peer.', invalidSource: 'Enter an IPv4 address or a network without host bits.',
    outsideScope: 'The rule must be within the mesh segment.', tooMany: 'Up to 256 rules per proxy.',
    invalidName: 'Enter a name of 1–64 characters without control characters.', invalidPort: 'Enter a port from 1 to 65535.',
    duplicatePort: 'That entry port is already configured.', http: 'Use an HTTP(S) origin without credentials, path, query or fragment.',
    tcp: 'Use host:port, for example localhost:5432.', maxTarget: 'Target must not exceed 512 bytes.',
    limit: 'Up to 64 proxies.', missing: 'This proxy has been removed. Cancel to reload.',
    awaiting: 'Waiting for status', noAddress: 'No mesh address',
    states: {
      listening: 'Listening', disabled: 'Disabled', waiting_network: 'Waiting for network', waiting_directory: 'Waiting for peer directory',
      blocked: 'Access blocked', port_in_use: 'Port in use', unsupported: 'Unsupported on this platform', bind_failed: 'Bind failed', invalid: 'Invalid configuration',
    },
  },
  zh: {
    title: '代理服务', add: '添加代理服务', edit: '编辑', editing: '编辑代理服务', remove: '删除', confirmDelete: '确认删除',
    empty: '将本机的组网地址转发到固定的 HTTP(S) 或 TCP 目标。',
    admin: '在 Windows 上保存更改需以管理员身份运行托盘。',
    loading: '正在读取代理服务…', readFailed: '刷新代理服务失败：', saveFailed: '保存失败：',
    saved: '代理设置已保存', save: '保存代理', saving: '保存中…', cancel: '取消', copy: '复制地址',
    name: '名称', kind: '类型', port: '入口端口', target: '固定目标', enabled: '启用服务', advertise: '在目录中发布',
    advertiseHint: '不发布只会隐藏目录条目，不会限制访问。',
    whitelist: '白名单', all: '同一组网网段内的所有已验证节点均可访问', none: '白名单为空，拒绝所有访问',
    broaden: '我确认对同一网段内的所有已验证节点开放此服务。',
    rules: (count: number) => `白名单 · ${count} 条规则`,
    sources: 'IPv4 或 CIDR', addSource: '添加', removeSource: '移除', pending: '请先添加输入的地址，或清空输入框再保存。',
    sourceHint: '单个 IPv4 和 /32 绑定设备身份。其他 CIDR 动态授权，包含今后加入该网段的节点。',
    noPeers: '当前目录中暂无节点。', unavailable: '节点不在目录中，保留原绑定',
    unbound: '地址尚未绑定，请勾选节点或移除规则。', reassigned: 'IP 已重新分配，请重新勾选新设备或移除规则。',
    noPeer: '请输入当前组网节点的 IPv4 地址。', invalidSource: '请输入合法的 IPv4 地址或主机位为零的 CIDR 网段。',
    outsideScope: '地址或网段必须在当前组网网段内。', tooMany: '每个代理最多 256 条规则。',
    invalidName: '名称需为 1–64 个字符，不能包含控制字符。', invalidPort: '入口端口范围为 1–65535。',
    duplicatePort: '入口端口已被其他代理使用。', http: '仅填写 HTTP(S) 源地址，不含凭据、路径、查询或片段。',
    tcp: '请填写主机名和端口，例如 localhost:5432。', maxTarget: '目标地址不能超过 512 字节。',
    limit: '最多可配置 64 个代理。', missing: '此代理已被删除，请取消编辑以刷新列表。',
    awaiting: '等待状态上报', noAddress: '暂无组网地址',
    states: {
      listening: '监听中', disabled: '已停用', waiting_network: '等待网络就绪', waiting_directory: '等待节点目录',
      blocked: '访问受阻', port_in_use: '端口被占用', unsupported: '当前平台不支持', bind_failed: '监听地址绑定失败', invalid: '配置无效',
    },
  },
});

type Texts = ReturnType<typeof t>;
type Copy = (value: string) => void;

/** The HTTP entry uses plain HTTP even when the fixed upstream uses TLS. */
export function ServiceAddress({ address, port, http, lang, onCopy }: {
  address: string; port: number; http: boolean; lang: Lang; onCopy: Copy;
}) {
  const endpoint = `${http ? 'http://' : ''}${address}:${port}`;
  return <button type="button" className="service-address" title={`${t(lang).copy}: ${endpoint}`} onClick={() => onCopy(endpoint)}>
    <code>{endpoint}</code><span>{t(lang).copy}</span>
  </button>;
}

function StateBadge({ state, text }: { state?: string; text: Texts }) {
  const tone = state === 'listening' ? 'ok' : !state || state === 'disabled' ? 'off' : state.startsWith('waiting_') ? 'warn' : 'error';
  const label = state && Object.hasOwn(text.states, state) ? text.states[state as keyof Texts['states']] : state;
  return <span className={`svc-badge ${tone}`}>{label || text.awaiting}</span>;
}

function accessLabel(service: ProxyConfig, text: Texts) {
  if (service.access_mode === 'all_mesh') return text.all;
  return service.allow_ips.length ? text.rules(service.allow_ips.length) : text.none;
}

function newService(): ProxyConfig {
  // WebViews may omit randomUUID for a custom-protocol origin. getRandomValues
  // is available in insecure contexts too; a 32-digit hex ID fits the same contract.
  const id = crypto.randomUUID?.() ?? Array.from(crypto.getRandomValues(new Uint8Array(16)),
    (byte) => byte.toString(16).padStart(2, '0')).join('');
  return {
    id, name: '', target: '', kind: 'http', listen_port: 0,
    enabled: false, advertise: true, access_mode: 'all_mesh', allow_ips: [], bindings: {},
  };
}

export function ProxyServices({ active, lang, windows, onCopy }: {
  active: boolean; lang: Lang; windows: boolean; onCopy: Copy;
}) {
  const text = t(lang);
  const [view, setView] = useState<ProxyView | null>(null);
  const [readError, setReadError] = useState('');
  const [saveError, setSaveError] = useState('');
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [editing, setEditing] = useState<ProxyConfig | null>(null);
  const [deleting, setDeleting] = useState('');

  // Only replace the snapshot. The open editor owns a separate draft, including
  // partially entered values and the identities chosen before the last refresh.
  useEffect(() => {
    if (!active || saving) return;
    let cancelled = false;
    let timer = 0;
    const poll = async () => {
      try {
        const next = await invoke('get_proxy_services');
        if (!cancelled) { setView(next); setReadError(''); }
      } catch (error) {
        if (!cancelled) setReadError(String(error));
      } finally {
        if (!cancelled) timer = window.setTimeout(poll, 5000);
      }
    };
    void poll();
    return () => { cancelled = true; window.clearTimeout(timer); };
  }, [active, saving]);

  function reset() {
    setEditing(null);
    setDeleting('');
    setSaveError('');
    setSaved(false);
  }

  async function save(services: ProxyConfig[]) {
    setSaving(true);
    setSaveError('');
    setSaved(false);
    try {
      const next = await invoke('save_proxy_services', { services });
      setView(next);
      reset();
      setSaved(true);
    } catch (error) {
      setSaveError(`${text.saveFailed}${String(error)}`);
    } finally { setSaving(false); }
  }

  function toggle(service: ProxyConfig) {
    if (!view) return;
    // Turning off a service is always possible, even with a stale grant. For
    // reactivation, show the conflicting rule and require an explicit choice.
    if (!service.enabled && service.access_mode === 'allowlist' && service.allow_ips.some((entry) => {
      const ip = exactIp(entry);
      return ip && bindingIssue(service, ip, view.status.peers.find((peer) => peer.virtual_ipv4 === ip));
    })) {
      reset();
      setEditing(service);
      return;
    }
    void save(view.services.map((s) => s.id === service.id ? { ...s, enabled: !s.enabled } : s));
  }

  const services = view?.services ?? [];
  const blocked = saving || !!readError;
  return <>
    <h2>{text.title}</h2>
    <div className="card proxy-card">
      {readError && <div role="alert" className="msg err">{text.readFailed}{readError}</div>}
      {!view && !readError && <span className="muted">{text.loading}</span>}
      {view?.status.error && <div role="alert" className="msg err">{view.status.error}</div>}
      {view && (editing ? <ProxyForm key={editing.id} initial={editing} text={text} view={view} saving={saving} stale={!!readError}
        onCancel={reset} onSave={save}/> : <>
        {!services.length && <p className="muted">{text.empty}</p>}
        {services.map((service) => {
          const { id, name, kind, enabled, listen_port, target } = service;
          return <div className="proxy-row" key={id}>
            <div className="proxy-line">
              <input type="checkbox" role="switch" checked={enabled} aria-label={`${text.enabled}: ${name}`} disabled={blocked || !!deleting}
                onChange={() => toggle(service)}/>
              <strong>{name}</strong>
              <StateBadge state={!readError && Object.hasOwn(view.status.states, id) ? view.status.states[id] : undefined} text={text}/>
              <div className="proxy-actions">
                {deleting === id ? <>
                  <button type="button" className="btn-mini" disabled={saving} onClick={reset}>{text.cancel}</button>
                  <button type="button" className="btn-mini danger" disabled={blocked} onClick={() => void save(services.filter((s) => s.id !== id))}>{text.confirmDelete}</button>
                </> : <>
                  <button type="button" className="btn-mini" disabled={blocked} onClick={() => { reset(); setEditing(service); }}>{text.edit}</button>
                  <button type="button" className="btn-mini" disabled={blocked} onClick={() => { reset(); setDeleting(id); }}>{text.remove}</button>
                </>}
              </div>
            </div>
            <div className="proxy-line">
              {view.status.address && !readError
                ? <ServiceAddress address={view.status.address} port={listen_port} http={kind === 'http'} lang={lang} onCopy={onCopy}/>
                : <span className="muted">{text.noAddress} · {kind.toUpperCase()} {listen_port}</span>}
              <span className="muted">→ <code>{target}</code></span>
            </div>
            <div className="proxy-note">{accessLabel(service, text)}{service.advertise && ` · ${text.advertise}`}</div>
          </div>;
        })}
        <div className="proxy-line">
          <button type="button" className="btn btn-ghost" disabled={blocked || services.length >= 64} onClick={() => { reset(); setEditing(newService()); }}>{text.add}</button>
          {services.length >= 64 && <span className="muted">{text.limit}</span>}
          {saving && <span role="status">{text.saving}</span>}
          {saved && <span className="ver-latest" role="status">{text.saved}</span>}
        </div>
      </>)}
      {saveError && <div role="alert" className="msg err">{saveError}</div>}
      {windows && <p className="proxy-note">{text.admin}</p>}
    </div>
  </>;
}

function ProxyForm({ initial, text, view, saving, stale, onCancel, onSave }: {
  initial: ProxyConfig; text: Texts; view: ProxyView; saving: boolean; stale: boolean;
  onCancel: () => void; onSave: (services: ProxyConfig[]) => Promise<void>;
}) {
  const { services, status } = view;
  const [draft, setDraft] = useState(initial);
  const [port, setPort] = useState(initial.listen_port ? String(initial.listen_port) : '');
  const [manual, setManual] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState('');
  const creating = !initial.listen_port;
  const whitelist = draft.access_mode === 'allowlist';
  const state = !stale && Object.hasOwn(status.states, draft.id) ? status.states[draft.id] : undefined;
  const broadening = initial.access_mode === 'allowlist' && !whitelist && (initial.enabled || state === 'listening');
  const peers = new Map(status.peers.map((p) => [p.virtual_ipv4, p]));

  function change(patch: Partial<ProxyConfig>) {
    setDraft({ ...draft, ...patch });
    setError('');
  }

  function add() {
    const result = addSources(draft, manual, peers, status.scope);
    if (result.error) { setError(`${result.entry} · ${text[result.error]}`); return; }
    change(result.access);
    setManual('');
  }

  function submit() {
    const name = draft.name.trim();
    const target = draft.target.trim();
    const listen_port = Number(port);
    if (!name || [...name].length > 64 || /\p{Cc}/u.test(name)) return setError(text.invalidName);
    if (!/^\d+$/.test(port) || listen_port < 1 || listen_port > 65535) return setError(text.invalidPort);
    if (services.some((s) => s.id !== draft.id && s.listen_port === listen_port)) return setError(text.duplicatePort);
    if (!validTarget(draft.kind, target)) return setError(`${text[draft.kind]} ${text.maxTarget}`);
    if (whitelist) {
      if (manual.trim()) return setError(text.pending);
      if (draft.allow_ips.length > 256) return setError(text.tooMany);
      for (const entry of draft.allow_ips) {
        const ip = exactIp(entry);
        const issue = sourceIssue(entry, status.scope) || (ip && bindingIssue(draft, ip, peers.get(ip)));
        if (issue) return setError(`${entry} · ${text[issue]}`);
      }
    }
    if (creating && services.length >= 64) return setError(text.limit);
    if (!creating && !services.some((s) => s.id === draft.id)) return setError(text.missing);
    if (broadening && !confirmed) return setError(text.broaden);
    // Preserve inactive rules and bindings verbatim. Only explicit peer selections
    // may change a binding; the current directory is never used to rebuild them.
    const next = { ...draft, name, target, listen_port };
    void onSave(creating ? [...services, next] : services.map((s) => s.id === draft.id ? next : s));
  }

  return <fieldset className="proxy-form" disabled={saving}>
    <div className="proxy-line"><strong>{creating ? text.add : text.editing}</strong>{!creating && <StateBadge state={state} text={text}/>}</div>
    <div className="proxy-fields">
      <label>{text.name}<input type="text" autoComplete="off" value={draft.name} placeholder="OneAPI" onChange={(e) => change({ name: e.target.value })}/></label>
      <label>{text.kind}<select value={draft.kind} onChange={(e) => change({ kind: e.target.value as ProxyConfig['kind'] })}>
        <option value="http">HTTP(S)</option><option value="tcp">TCP</option>
      </select></label>
      <label>{text.port}<input type="text" inputMode="numeric" placeholder="13000" value={port} onChange={(e) => { setPort(e.target.value); setError(''); }}/></label>
      <label className="proxy-target">{text.target}<input type="text" autoComplete="off" spellCheck={false} value={draft.target}
        placeholder={draft.kind === 'http' ? 'https://oneapi.example.com' : 'localhost:5432'} onChange={(e) => change({ target: e.target.value })}/></label>
    </div>
    <div className="proxy-line proxy-switches">
      <label><input type="checkbox" role="switch" checked={draft.enabled} onChange={(e) => change({ enabled: e.target.checked })}/>{text.enabled}</label>
      <label><input type="checkbox" role="switch" checked={draft.advertise} onChange={(e) => change({ advertise: e.target.checked })}/>{text.advertise}</label>
      <label><input type="checkbox" role="switch" checked={whitelist} onChange={(e) => {
        setConfirmed(false);
        change({ access_mode: e.target.checked ? 'allowlist' : 'all_mesh' });
      }}/>{text.whitelist}</label>
    </div>
    {!draft.advertise && <p className="proxy-note">{text.advertiseHint}</p>}
    <div className="proxy-access">
      <div className="proxy-line"><strong>{accessLabel(draft, text)}</strong>{status.scope && <code>{status.scope}</code>}</div>
      {broadening && <label className="proxy-check proxy-warning"><input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)}/>{text.broaden}</label>}
      {whitelist && <>
        <PeerChoices draft={draft} text={text} peers={peers} onChange={change}/>
        <div className="proxy-line">
          <label htmlFor="proxy-sources">{text.sources}</label>
          <input id="proxy-sources" type="text" value={manual} placeholder="10.240.0.3, 10.240.1.0/24" autoComplete="off" spellCheck={false}
            onChange={(e) => { setManual(e.target.value); setError(''); }}
            onKeyDown={(e) => { if (e.key === 'Enter' && !e.nativeEvent.isComposing) { e.preventDefault(); add(); } }}/>
          <button type="button" className="btn btn-ghost" disabled={!manual.trim() || stale} onClick={add}>{text.addSource}</button>
        </div>
        <p className="proxy-note">{text.sourceHint}</p>
      </>}
    </div>
    {error && <div className="msg err" role="alert">{error}</div>}
    <div className="proxy-line">
      <button type="button" className="btn btn-primary" disabled={stale || (broadening && !confirmed)} onClick={submit}>{saving ? text.saving : text.save}</button>
      <button type="button" className="btn btn-ghost" onClick={onCancel}>{text.cancel}</button>
    </div>
  </fieldset>;
}

function PeerChoices({ draft, text, peers, onChange }: {
  draft: ProxyConfig; text: Texts; peers: Map<string, ProxyPeer>; onChange: (patch: Partial<ProxyConfig>) => void;
}) {
  const exact = new Set(draft.allow_ips.map(exactIp));
  return <>
    {peers.size === 0 ? <p className="proxy-note">{text.noPeers}</p> : <div className="proxy-peers">
      {[...peers].map(([ip, peer]) => {
        const checked = exact.has(ip) && !bindingIssue(draft, ip, peer);
        return <label className="proxy-check" key={peer.device_id} title={peer.device_id}>
          <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked ? selectPeer(draft, peer) : removeSource(draft, ip))}/>
          <span>{peer.name || peer.device_id}</span><code>{ip}</code>
        </label>;
      })}
    </div>}
    {draft.allow_ips.map((entry) => {
      const ip = exactIp(entry);
      const peer = ip ? peers.get(ip) : undefined;
      const issue = ip && bindingIssue(draft, ip, peer);
      if (peer && !issue) return null;
      return <div key={entry} className="proxy-line proxy-rule">
        <code>{entry}</code>
        {issue ? <span className="proxy-warning">{text[issue]}</span> : ip && <span className="muted">{text.unavailable}</span>}
        <button type="button" className="btn-mini" aria-label={`${text.removeSource} ${entry}`} onClick={() => onChange(removeSource(draft, entry))}>{text.removeSource}</button>
      </div>;
    })}
  </>;
}
