// Meshlet console API client.
// - Cookie session (same-origin); mutating requests carry X-Requested-With (CSRF guard).
// - Errors surface the unified envelope { error: { code, message } }.

export interface Network {
  id: string;
  name: string;
  overlay_cidr: string;
  status: string;
  created_at: string;
  /** Number of the latest recorded config revision (0 = none yet). */
  revision_id: number;
  /** pending | applying | applied | failed | rollback_pending | rolled_back. */
  apply_status: string;
  /** Full tunnel (ADR-015): all device traffic egresses through the hub. */
  full_tunnel: boolean;
}

export interface ConfigRevision {
  convergence?: {
    device_apply_status: string;
    pending_device_ids: string[];
    device_errors: Record<string, string>;
    hub_recovery_error: string | null;
    business_health: string;
  };
  network_id: string;
  revision: number;
  desired_config_hash: string;
  /** pending | applying | applied | failed | rollback_pending | rolled_back. */
  apply_status: string;
  created_at: string;
  /** Set only after a successful apply; null otherwise. */
  applied_at: string | null;
  /** Failure diagnostics (null on success) — a failed apply returns 200, not an error. */
  error_summary: string | null;
}

/** Device-side dataplane readings reported via heartbeat (§7.5); null fields = not read. */
export interface DataplaneEvidence {
  /** Interface MTU reading from `ip link show`. */
  tunnel_mtu: number | null;
  /** Whether ownership-commented meshlet NAT rules exist in the kernel (gateway devices). */
  nat_rules_present: boolean | null;
  /** Whether meshlet SNAT rules exist in the kernel (POSTROUTING chain; distinguishes dnat_snat from dnat_only). */
  nat_snat_rules_present: boolean | null;
  /** Payload size of the successful DF probe (`ping -M do`); null = not verified. */
  mtu_probe_payload: number | null;
}

/** Direct-connect link status this device reported for one peer (P2P, §12.3). */
export interface DirectLink {
  /** Peer WireGuard public key (unique per device). */
  public_key: string;
  /** Peer overlay address. */
  virtual_ipv4: string;
  /** direct | direct_pending — relay peers are not reported (absence = relay). */
  link_state: 'direct' | 'direct_pending';
  /** Seconds since the last direct handshake at probe time; null = no reading yet. */
  last_handshake_age_secs: number | null;
  /** Peer display name (R-DIAG-2); older servers omit it. */
  peer_name?: string;
  /** p2p_direct | direct_pending | hub_relay (R-DIAG-2); older servers omit it. */
  connection_mode?: string;
  /** Direct endpoint ip:port (R-DIAG-2); older servers omit it. */
  endpoint?: string;
  /** Measured direct-path RTT in ms (R-DIAG-2); older servers omit it. */
  rtt_ms?: number | null;
  /** Last handshake Unix seconds (R-DIAG-2); older servers omit it. */
  last_handshake_at?: number | null;
  /** Cumulative rx bytes (R-DIAG-2); older servers omit it. */
  rx_bytes?: number;
  /** Cumulative tx bytes (R-DIAG-2); older servers omit it. */
  tx_bytes?: number;
  /** SEL-004 all candidate endpoint details (endpoint/RTT/loss/current+reason). */
  candidates?: DirectCandidate[];
}

/** SEL-004 single direct candidate endpoint detail for a peer. */
export interface DirectCandidate {
  /** Candidate endpoint ip:port. */
  endpoint: string;
  /** lan | public. */
  kind: string;
  /** Window RTT median in ms; null = no RTT sample (all lost / unmeasured). */
  rtt_ms: number | null;
  /** Window loss rate 0.0..=1.0. */
  loss_rate: number;
  /** Whether this candidate is the currently selected direct endpoint. */
  selected: boolean;
  /** Selection reason (current / backup). */
  reason: string;
}

/** One interface entry in the R-DIAG snapshot (name / address / state / MTU). */
export interface InterfaceDiagnostic {
  name: string;
  /** Dotted quad; empty string = no IPv4 address. */
  ipv4: string;
  prefix: number | null;
  /** up | down | unknown. */
  state: string;
  mtu: number | null;
}

/** One wg peer reading in the R-DIAG snapshot (`wg show dump` parsed). */
export interface WgPeerDiagnostic {
  public_key: string;
  /** ip:port; empty = not configured. */
  endpoint: string;
  /** Comma-separated CIDR list. */
  allowed_ips: string;
  /** Unix seconds; 0 = never handshaked. */
  last_handshake: number;
  rx_bytes: number;
  tx_bytes: number;
}

/** Severity of one netcheck finding (snake_case over the wire). */
export type NetCheckSeverity = 'info' | 'warn' | 'fault';

/** Overall netcheck verdict (snake_case over the wire). */
export type NetCheckOverall = 'healthy' | 'degraded' | 'down' | 'unknown';

/** One named root-cause finding with its targeted fix (NET-DIAG-2). */
export interface NetCheckFinding {
  /** Stable identifier (the ledger aggregates by it). */
  id: string;
  severity: NetCheckSeverity;
  /** One-line verdict. */
  title: string;
  /** Why this leads to instability / breakage. */
  cause: string;
  /** The targeted fix for this exact situation. */
  remediation: string;
}

/** Connectivity probe readings; every field null = not probed (no guessing). */
export interface NetCheckProbes {
  gateway: string | null;
  gateway_ok: boolean | null;
  public_target: string | null;
  public_ok: boolean | null;
  dns_target: string | null;
  dns_ok: boolean | null;
}

/** The verdict of one netcheck run (NET-DIAG-2), attached to a snapshot. */
export interface NetCheckVerdict {
  collected_at: string | null;
  overall: NetCheckOverall;
  score: number;
  findings: NetCheckFinding[];
  /** null = probes did not run on this pass (agent heartbeat path). */
  probes: NetCheckProbes | null;
}

/** R-DIAG network diagnostics: three snapshots the agent reports each heartbeat. */
export interface NetworkDiagnostics {
  /** Agent-local ISO-8601 collection time; null = incomplete collection. */
  collected_at: string | null;
  /** Raw route table lines (ip route / route print). */
  route_table: string[];
  interfaces: InterfaceDiagnostic[];
  wg: WgPeerDiagnostic[];
  /** NET-DIAG-2 fault-location verdict; null = older snapshot without it. */
  netcheck: NetCheckVerdict | null;
}

/** One finding's aggregated stat across a fleet (NET-DIAG-3). */
export interface NetCheckFindingStat {
  id: string;
  title: string;
  severity: NetCheckSeverity;
  /** Runs where this finding appeared and the overall was degraded/down. */
  unhealthy_runs: number;
  /** Runs where this finding appeared and the overall was healthy. */
  healthy_runs: number;
  /** Distinct devices that ever reported it. */
  devices: number;
}

/** Per-device netcheck rollup (NET-DIAG-3). */
export interface NetCheckDeviceStat {
  device_id: string;
  /** Registry name; empty when the device was deleted (see `registered`). */
  name: string;
  /**
   * Whether the device still exists in the registry. Deleted devices keep
   * their historical runs (the ledger has no FK) but are labeled, never
   * shown as live unnamed members.
   */
  registered: boolean;
  latest_score: number;
  latest_overall: NetCheckOverall;
  avg_score: number;
  runs: number;
  latest_collected_at?: string | null;
  last_reported_at: string | null;
}

/** One day-bucketed score point (NET-DIAG-3). */
export interface NetCheckTimelineBucket {
  day: string;
  avg_score: number;
  min_score: number;
  runs: number;
}

/** Layered fault statistics across all devices of a network (NET-DIAG-3). */
export interface NetCheckAggregate {
  total_runs: number;
  /** overall → run count. */
  overall_counts: Record<string, number>;
  /** Findings ranked by unhealthy co-occurrence. */
  findings: NetCheckFindingStat[];
  /** Per-device latest/average scores, newest first. */
  devices: NetCheckDeviceStat[];
  /** Score timeline bucketed by day, oldest first. */
  timeline: NetCheckTimelineBucket[];
}

export interface Device {
  id: string;
  network_id: string;
  name: string;
  virtual_ipv4: string;
  public_key: string;
  fingerprint: string;
  status: string;
  created_at: string;
  /** Last evidence timestamp (enroll / heartbeat / report arrival). */
  last_seen_at: string | null;
  /** online | tunnel_only | offline — a fresh handshake alone is not "online". */
  online_state: string;
  /** agent_report | handshake | enrollment | none — the data source behind the state. */
  presence_source: string;
  /** Last heartbeat dataplane evidence; null = no agent has reported yet. */
  dataplane_evidence: DataplaneEvidence | null;
  /** Approval time for self-registered devices; null = enrolled via invite. */
  approved_at: string | null;
  /** Direct links this device reported in its latest heartbeat; empty = all relay / not reported. */
  direct_links: DirectLink[];
  /** R-DIAG network diagnostics snapshots (routes/interfaces/wg); null = none reported. */
  diagnostics: NetworkDiagnostics | null;
  /** Hub-observed source endpoint `observed_ip:listen_port`; null = no heartbeat observed or agent never reported its port. */
  observed_endpoint: string | null;
  /** Public candidate endpoint (present only when the observed address is not private); null = no observation / same LAN. */
  public_endpoint: string | null;
}

export interface InviteCreated {
  invite_id: string;
  /** Raw token: shown exactly once, the server stores only its digest (§11.3). */
  token: string;
  expires_at: string | null;
}

/**
 * Long-lived, reusable self-registration credential (device bootstrap entry) —
 * unlike one-shot invites.
 */
export interface BootstrapTokenCreated {
  token_id: string;
  /** Raw token: shown exactly once, the server stores only its digest (§11.3). */
  token: string;
  /** null = unlimited uses. */
  max_uses: number | null;
}

export interface BootstrapToken {
  id: string;
  network_id: string;
  /** null = unlimited uses. */
  max_uses: number | null;
  used_count: number;
  created_at: string;
  /** Set once revoked; null = still active. */
  revoked_at: string | null;
}

/**
 * Pending device self-registration (registered via a bootstrap token). The
 * device is not in the dataplane until approved; it has no `devices` row yet.
 */
export interface DeviceRegistration {
  replaces_id?: string | null;
  automatic?: boolean;
  id: string;
  network_id: string;
  name: string;
  platform: string;
  public_key: string;
  requested_at: string;
  /** Last pending-period agent heartbeat; null = the agent never reported. */
  last_report_at: string | null;
  /** Heartbeat dataplane evidence — for a pending device this is the only place it surfaces. */
  dataplane_evidence: DataplaneEvidence | null;
}

/**
 * Approve result: the overlay IP is allocated at approval time (ADR-004) and a
 * new revision is recorded. There is no agent_token field — the device keeps
 * the credential it received at registration.
 */
export interface ApproveRegistration {
  device_id: string;
  network_id: string;
  virtual_ipv4: string;
  fingerprint: string;
  revision_id: number;
  apply_status: string;
  approved_at: string;
}

export interface SessionUser {
  user_id: string;
  email: string;
  /** True when the login still needs a TOTP code (no session issued yet). */
  two_factor_required: boolean;
  /** True when the account has TOTP enabled. */
  two_factor_enabled: boolean;
}

/** Reference to the config revision an operation recorded (server: RevisionRef). */
export interface RevisionRef {
  revision_id: number;
  apply_status: string;
}

export interface LanRoute {
  id: string;
  network_id: string;
  gateway_device_id: string;
  destination_cidr: string;
  /** direct | alias */
  route_mode: string;
  /** dual_route | controlled_snat */
  return_path_mode: string;
  /** pending | applied | failed — desired-state marker, not a live route. */
  status: string;
  revision_id: number;
  apply_status: string;
}

/** Alias mapping (ADR-006): equal-prefix virtual translation of a LAN route. */
export interface AliasMapping {
  id: string;
  network_id: string;
  /** Bound alias-mode route — alias and route are one ownership unit (§12.6). */
  lan_route_id: string;
  /** Virtual prefix (same length as target). */
  alias_cidr: string;
  /** Real LAN prefix — derived server-side from the bound route, never set by the client. */
  target_cidr: string;
  /** dnat_snat | dnat_only. */
  translation_mode: string;
  /** pending | applied | failed — desired-state marker. */
  status: string;
  revision_id: number;
  apply_status: string;
}

/** Network segment: a trust group whose CIDR is a strict overlay subnet. */
export interface Segment {
  id: string;
  network_id: string;
  name: string;
  cidr: string;
  /** active | quarantined */
  status: string;
  created_at: string;
  revision_id: number;
}

/** One-way segment trust grant (ADR-012); applied grants affect plans. */
export interface SegmentGrant {
  id: string;
  network_id: string;
  source_segment_id: string;
  destination_segment_id: string;
  /** pending | applied | revoked */
  status: string;
  created_at: string;
  revoked_at: string | null;
  revision_id: number;
  apply_status: string;
}

/** One /32 host forwarding unit (route + alias are created and removed together). */
export interface HostForward {
  id: string;
  network_id: string;
  gateway_device_id: string;
  target_ipv4: string;
  alias_ipv4: string;
  /** dnat_snat | dnat_only. */
  translation_mode: string;
  /** pending | applied | failed — desired-state marker. */
  status: string;
  revision_id: number;
  apply_status: string;
}

/** MT-002/MT-003 task channel: server dispatch → agent ack/run/report; user confirm/retry. */
export interface Task {
  id: string;
  network_id: string;
  target_device_id: string;
  cmd: string;
  workdir: string | null;
  timeout_secs: number | null;
  /** assigned | acked | running | done | failed. */
  state: string;
  retry_limit: number;
  result_ref: string | null;
  exit_code: number | null;
  log_tail: string | null;
  /** User-side confirmation timestamp; the agent never sets this ("agent must not self-mark done"). */
  confirmed_at: string | null;
  /** User-side rejection timestamp → a rerun generation was dispatched. */
  rejected_at: string | null;
  /** Parent task id for rerun generations (`{root}-r{n}`); null for the first generation. */
  parent_task_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface TaskAssignInput {
  target_device_id: string;
  cmd: string;
  workdir?: string;
  timeout_secs?: number;
  /** Idempotency key; omitted → server generates `task-{seq}`. */
  id?: string;
}

/** One of the 13 network diagnostics checks (§12.7). */
export interface DiagnosticCheck {
  id: string;
  name: string;
  /** control_plane | tunnel | routing | forwarding | alias — fault layer. */
  layer: string;
  /** pass | fail | warning | unavailable | not_applicable. */
  status: string;
  detail: string;
  /** Actionable local step (empty when the server cannot act on this check). */
  suggestion: string;
}

/** Latest persisted diagnostics snapshot for a network (§12.7). */
export interface DiagnosticsReport {
  network_id: string;
  checked_at: string;
  checks: DiagnosticCheck[];
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** Audit trail entry (`/api/v1/audit`). Detail is a controlled-field map; secrets never enter. */
export interface AuditEvent {
  id: string;
  created_at: string;
  actor_id: string;
  action: string;
  target_type: string;
  target_id: string;
  detail: Record<string, unknown> | null;
}

export interface AuditPage {
  total: number;
  events: AuditEvent[];
}

/** Result of a local consistency snapshot (`VACUUM INTO`); restore is an offline CLI step. */
export interface BackupResult {
  path: string;
  created_at: string;
  bytes: number;
  networks: number;
  devices: number;
  routes: number;
  invites: number;
  revisions: number;
}

export interface ApiTokenCreated {
  token_id: string;
  /** Raw token, returned exactly once — the server stores only its SHA-256 digest. */
  token: string;
}

export interface ApiToken {
  id: string;
  scope: 'read' | 'write';
  created_at: string;
  last_used_at: string | null;
}

/** R-06 L4 publish object: one listener bind on a device, traffic gated by policy. */
export interface PublishForward {
  id: string;
  network_id: string;
  device_id: string;
  /** tcp | udp */
  protocol: string;
  /** Socket the agent binds on the device, e.g. `0.0.0.0:8081`. */
  listener_address: string;
  backend_address: string;
  allowed_source_cidrs: string[];
  /** Read-only count: the server never echoes raw bearer tokens. */
  allowed_bearer_token_count: number;
  enabled: boolean;
  created_at: string;
  revision_id: number;
}

export interface PublishForwardInput {
  device_id: string;
  protocol: string;
  listener_address: string;
  backend_address: string;
  allowed_source_cidrs: string[];
  /** Raw tokens are shown only on the create form; the read view keeps a count. */
  allowed_bearer_tokens: string[];
  enabled: boolean;
}

/** HTTP(S) route: host + path prefix → backend on the device's shared listener. */
export interface PublishHttpRoute {
  id: string;
  network_id: string;
  device_id: string;
  hostname: string;
  path_prefix: string;
  backend_address: string;
  /** The one socket the agent binds for every route on this device. */
  listener_address: string;
  allowed_source_cidrs: string[];
  allowed_bearer_token_count: number;
  /** true = SNI sniff + TLS byte pass-through; never TLS termination. */
  tls_passthrough: boolean;
  created_at: string;
  revision_id: number;
}

export interface PublishHttpRouteInput {
  device_id: string;
  hostname: string;
  path_prefix: string;
  backend_address: string;
  listener_address: string;
  allowed_source_cidrs: string[];
  allowed_bearer_tokens: string[];
  tls_passthrough: boolean;
}

/** Probe plus the last reported state merged in from the agent's upload. */
export interface PublishProbe {
  id: string;
  network_id: string;
  device_id: string;
  /** tcp | http */
  target_kind: string;
  address: string;
  path: string | null;
  expected_status: number | null;
  timeout_secs: number;
  interval_secs: number;
  enabled: boolean;
  /** healthy | unreachable; null until the agent has reported. */
  last_state: string | null;
  last_checked_at: string | null;
  last_detail: string | null;
  created_at: string;
  revision_id: number;
}

export interface PublishProbeInput {
  device_id: string;
  target_kind: string;
  address: string;
  path: string | null;
  expected_status: number | null;
  timeout_secs: number;
  interval_secs: number;
  enabled: boolean;
}

/** Split-horizon DNS answer; one socket per device, internal suffix only. */
export interface PublishDnsRecord {
  id: string;
  network_id: string;
  device_id: string;
  name: string;
  address: string;
  ttl: number;
  priority: number;
  /** Socket the first record of this device's set pins the DNS listener to. */
  bind_address: string;
  internal_suffix: string;
  created_at: string;
  revision_id: number;
}

export interface PublishDnsRecordInput {
  device_id: string;
  name: string;
  address: string;
  ttl: number;
  priority: number;
  bind_address: string;
  internal_suffix: string;
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      'x-requested-with': 'XMLHttpRequest',
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });
  if (res.status === 204) {
    return undefined as T;
  }
  const json = await res.json().catch(() => null);
  if (!res.ok) {
    throw new ApiError(
      res.status,
      json?.error?.code ?? 'internal',
      json?.error?.message ?? res.statusText,
    );
  }
  return json as T;
}

export const api = {
  me: () => request<SessionUser>('GET', '/auth/me'),
  login: (email: string, password: string, code?: string) =>
    request<SessionUser>('POST', '/auth/login', { email, password, ...(code ? { code } : {}) }),
  logout: () => request<void>('POST', '/auth/logout', {}),
  bootstrap: (email: string, password: string) =>
    request<SessionUser>('POST', '/auth/bootstrap', { email, password }),
  listNetworks: () => request<Network[]>('GET', '/networks'),
  createNetwork: (name: string, overlay_cidr: string) =>
    request<Network>('POST', '/networks', { name, overlay_cidr }),
  listDevices: (networkId: string) =>
    request<Device[]>('GET', `/networks/${networkId}/devices`),
  // --- MT-002/MT-003 task queue (dispatch + user confirm/retry) ---
  listTasks: (networkId: string) =>
    request<Task[]>('GET', `/networks/${networkId}/tasks`),
  createTask: (networkId: string, input: TaskAssignInput) =>
    request<Task>('POST', `/networks/${networkId}/tasks`, input),
  /** User-side confirmation: only a `done` task can be confirmed (idempotent). */
  confirmTask: (networkId: string, taskId: string) =>
    request<Task>('POST', `/networks/${networkId}/tasks/${taskId}/confirm`, {}),
  /** User-side rejection → server dispatches a rerun generation (`{root}-r{n}`). */
  retryTask: (networkId: string, taskId: string) =>
    request<Task>('POST', `/networks/${networkId}/tasks/${taskId}/retry`, {}),
  createInvite: (networkId: string, maxUses: number) =>
    request<InviteCreated>('POST', `/networks/${networkId}/invites`, { max_uses: maxUses }),
  revokeInvite: (networkId: string, inviteId: string) =>
    request<void>('DELETE', `/networks/${networkId}/invites/${inviteId}`),
  /** Omit maxUses for an unlimited-use token — the field is simply absent from the body. */
  createBootstrapToken: (networkId: string, maxUses?: number) =>
    request<BootstrapTokenCreated>(
      'POST',
      `/networks/${networkId}/bootstrap-tokens`,
      maxUses === undefined ? {} : { max_uses: maxUses },
    ),
  listBootstrapTokens: (networkId: string) =>
    request<BootstrapToken[]>('GET', `/networks/${networkId}/bootstrap-tokens`),
  revokeBootstrapToken: (networkId: string, tokenId: string) =>
    request<void>('DELETE', `/networks/${networkId}/bootstrap-tokens/${tokenId}`),
  revokeDevice: (networkId: string, deviceId: string) =>
    request<RevisionRef>(
      'POST',
      `/networks/${networkId}/devices/${deviceId}/revoke`,
    ),
  /** Reassigns a device's virtual IP: frees the old address, records a revision (202). */
  setDeviceVirtualIp: (networkId: string, deviceId: string, virtualIpv4: string) =>
    request<{ device: Device; revision: RevisionRef }>(
      'POST',
      `/networks/${networkId}/devices/${deviceId}/virtual-ip`,
      { virtual_ipv4: virtualIpv4 },
    ),
  /** Flips the per-network full-tunnel switch (ADR-015); records a revision (202). */
  setNetworkFullTunnel: (networkId: string, fullTunnel: boolean) =>
    request<{ network: Network; revision: RevisionRef }>(
      'PUT',
      `/networks/${networkId}/full-tunnel`,
      { full_tunnel: fullTunnel },
    ),
  listRegistrations: (networkId: string) =>
    request<DeviceRegistration[]>('GET', `/networks/${networkId}/registrations`),
  /** Approves a pending registration: allocates the overlay IP, records a revision. */
  approveRegistration: (networkId: string, deviceId: string, replace?: string | null) =>
    request<ApproveRegistration>(
      'POST',
      `/networks/${networkId}/devices/${deviceId}/approve${replace ? `?replace=${encodeURIComponent(replace)}` : ''}`,
    ),
  /** Denies (drops) a pending registration; the device may re-register later. */
  denyRegistration: (networkId: string, deviceId: string) =>
    request<void>('POST', `/networks/${networkId}/devices/${deviceId}/deny`),
  listRevisions: (networkId: string, signal?: AbortSignal) =>
    request<ConfigRevision[]>(
      'GET',
      `/networks/${networkId}/config-revisions`,
      undefined,
      signal,
    ),
  applyRevision: (networkId: string, revision: number) =>
    request<ConfigRevision>(
      'POST',
      `/networks/${networkId}/config-revisions/${revision}/apply`,
    ),
  rollbackRevision: (networkId: string, revision: number) =>
    request<ConfigRevision>(
      'POST',
      `/networks/${networkId}/config-revisions/${revision}/rollback`,
    ),
  listRoutes: (networkId: string) =>
    request<LanRoute[]>('GET', `/networks/${networkId}/routes`),
  createRoute: (
    networkId: string,
    gateway_device_id: string,
    destination_cidr: string,
    return_path_mode: string,
    /** direct (default) | alias — alias mode marks the route as translated (§5). */
    route_mode?: string,
  ) =>
    request<LanRoute>('POST', `/networks/${networkId}/routes`, {
      gateway_device_id,
      destination_cidr,
      return_path_mode,
      ...(route_mode ? { route_mode } : {}),
    }),
  deleteRoute: (networkId: string, routeId: string) =>
    request<void>('DELETE', `/networks/${networkId}/routes/${routeId}`),
  listAliases: (networkId: string) =>
    request<AliasMapping[]>('GET', `/networks/${networkId}/aliases`),
  createAlias: (
    networkId: string,
    lan_route_id: string,
    alias_cidr: string,
    translation_mode?: string,
  ) =>
    request<AliasMapping>('POST', `/networks/${networkId}/aliases`, {
      lan_route_id,
      alias_cidr,
      ...(translation_mode ? { translation_mode } : {}),
    }),
  /** Removes the mapping AND its bound route in one revision (§12.6). */
  deleteAlias: (networkId: string, aliasId: string) =>
    request<void>('DELETE', `/networks/${networkId}/aliases/${aliasId}`),
  listSegments: (networkId: string) =>
    request<Segment[]>('GET', `/networks/${networkId}/segments`),
  createSegment: (networkId: string, name: string, cidr: string) =>
    request<Segment>('POST', `/networks/${networkId}/segments`, { name, cidr }),
  listSegmentGrants: (networkId: string) =>
    request<SegmentGrant[]>('GET', `/networks/${networkId}/segment-grants`),
  createSegmentGrant: (
    networkId: string,
    source_segment_id: string,
    destination_segment_id: string,
  ) =>
    request<SegmentGrant>(
      'POST',
      `/networks/${networkId}/segment-grants`,
      { source_segment_id, destination_segment_id },
    ),
  applySegmentGrant: (networkId: string, grantId: string) =>
    request<SegmentGrant>(
      'POST',
      `/networks/${networkId}/segment-grants/${grantId}/apply`,
    ),
  revokeSegmentGrant: (networkId: string, grantId: string) =>
    request<void>(
      'DELETE',
      `/networks/${networkId}/segment-grants/${grantId}`,
    ),
  listHostForwards: (networkId: string) =>
    request<HostForward[]>('GET', `/networks/${networkId}/host-forwards`),
  createHostForward: (
    networkId: string,
    gateway_device_id: string,
    target_ipv4: string,
    alias_ipv4: string,
    translation_mode?: string,
  ) =>
    request<HostForward>('POST', `/networks/${networkId}/host-forwards`, {
      gateway_device_id,
      target_ipv4,
      alias_ipv4,
      ...(translation_mode ? { translation_mode } : {}),
    }),
  deleteHostForward: (networkId: string, aliasId: string) =>
    request<void>('DELETE', `/networks/${networkId}/host-forwards/${aliasId}`),
  // --- R-06 service publishing (desired-state objects the agent reconciles) ---
  listPublishForwards: (networkId: string) =>
    request<PublishForward[]>('GET', `/networks/${networkId}/publish/forwards`),
  createPublishForward: (networkId: string, input: PublishForwardInput) =>
    request<PublishForward>('POST', `/networks/${networkId}/publish/forwards`, input),
  deletePublishForward: (networkId: string, forwardId: string) =>
    request<void>('DELETE', `/networks/${networkId}/publish/forwards/${forwardId}`),
  listPublishHttpRoutes: (networkId: string) =>
    request<PublishHttpRoute[]>('GET', `/networks/${networkId}/publish/http-routes`),
  createPublishHttpRoute: (networkId: string, input: PublishHttpRouteInput) =>
    request<PublishHttpRoute>('POST', `/networks/${networkId}/publish/http-routes`, input),
  deletePublishHttpRoute: (networkId: string, routeId: string) =>
    request<void>('DELETE', `/networks/${networkId}/publish/http-routes/${routeId}`),
  listPublishProbes: (networkId: string) =>
    request<PublishProbe[]>('GET', `/networks/${networkId}/publish/probes`),
  createPublishProbe: (networkId: string, input: PublishProbeInput) =>
    request<PublishProbe>('POST', `/networks/${networkId}/publish/probes`, input),
  deletePublishProbe: (networkId: string, probeId: string) =>
    request<void>('DELETE', `/networks/${networkId}/publish/probes/${probeId}`),
  listPublishDnsRecords: (networkId: string) =>
    request<PublishDnsRecord[]>('GET', `/networks/${networkId}/publish/dns-records`),
  createPublishDnsRecord: (networkId: string, input: PublishDnsRecordInput) =>
    request<PublishDnsRecord>('POST', `/networks/${networkId}/publish/dns-records`, input),
  deletePublishDnsRecord: (networkId: string, recordId: string) =>
    request<void>('DELETE', `/networks/${networkId}/publish/dns-records/${recordId}`),
  /** Latest persisted diagnostics snapshot; 404 when never run. */
  getDiagnostics: (networkId: string) =>
    request<DiagnosticsReport>('GET', `/networks/${networkId}/diagnostics`),
  /** Run the 13 checks now and persist the snapshot. */
  runDiagnostics: (networkId: string) =>
    request<DiagnosticsReport>('POST', `/networks/${networkId}/diagnostics`, {}),
  /** NET-DIAG-3: layered fault statistics across all devices. */
  getNetcheckAggregate: (networkId: string) =>
    request<NetCheckAggregate>('GET', `/networks/${networkId}/netcheck`),
  // --- operations: audit / backup / API tokens (backend already implemented) ---
  listAudit: (limit = 20, offset = 0) =>
    request<AuditPage>('GET', `/audit?limit=${limit}&offset=${offset}`),
  createBackup: () => request<BackupResult>('POST', '/system/backup', {}),
  listApiTokens: () => request<ApiToken[]>('GET', '/auth/tokens'),
  createApiToken: (scope: 'read' | 'write') =>
    request<ApiTokenCreated>('POST', '/auth/tokens', { scope }),
  revokeApiToken: (tokenId: string) =>
    request<void>('DELETE', `/auth/tokens/${tokenId}`),
};
