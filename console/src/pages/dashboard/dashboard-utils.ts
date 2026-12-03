import type {
  ConfigRevision,
  Device,
  DeviceRegistration,
  DiagnosticsReport,
  PublishProbe,
  Task,
} from '../../api';

/**
 * Dashboard aggregation — pure functions only.
 *
 * The console has no summary endpoint and no data-fetching library. Everything
 * the overview needs is derived from the same list endpoints the domain pages
 * already use. Keeping the derivation here (instead of inside the component)
 * makes the numbers testable and keeps "what counts as healthy" in one place.
 *
 * Never infer liveness from a bare WireGuard handshake: `online_state` is the
 * only authoritative presence field (`tunnel_only` is deliberately not online).
 */

export type HealthLevel = 'healthy' | 'warning' | 'critical';

export interface DashboardInput {
  devices: Device[];
  registrations: DeviceRegistration[];
  revisions: ConfigRevision[];
  tasks: Task[];
  diagnostics: DiagnosticsReport | null;
  probes: PublishProbe[];
}

export interface DeviceOverview {
  total: number;
  active: number;
  online: number;
  tunnelOnly: number;
  offline: number;
  /** Devices reported at least one established direct link this heartbeat. */
  withDirectLink: number;
  /** Active devices that report no direct link — all traffic relays via hub. */
  relayOnly: number;
}

export interface RevisionOverview {
  number: number | null;
  applyStatus: string | null;
  /** Hub applied, every device receipt applied, and business probe healthy. */
  converged: boolean;
  awaitingDevices: number;
  failedDevices: number;
  hubRecoveryError: string | null;
}

export interface TaskOverview {
  failed: number;
  inFlight: number;
  awaitingConfirmation: number;
}

export interface DiagnosticsOverview {
  run: boolean;
  checkedAt: string | null;
  total: number;
  pass: number;
  fail: number;
  warning: number;
  unavailable: number;
  notApplicable: number;
}

export interface Overview {
  devices: DeviceOverview;
  pendingRegistrations: number;
  revision: RevisionOverview;
  tasks: TaskOverview;
  diagnostics: DiagnosticsOverview;
  probes: { total: number; healthy: number; unhealthy: number };
  health: HealthLevel;
}

const count = <T>(rows: T[], predicate: (row: T) => boolean): number =>
  rows.reduce((n, row) => (predicate(row) ? n + 1 : n), 0);

/** `device_apply_status` is a coarse summary; the per-device map is the detail. */
function revisionOverview(revisions: ConfigRevision[]): RevisionOverview {
  const latest = revisions.at(-1);
  if (!latest) {
    return {
      number: null,
      applyStatus: null,
      converged: false,
      awaitingDevices: 0,
      failedDevices: 0,
      hubRecoveryError: null,
    };
  }
  const convergence = latest.convergence;
  const awaiting = convergence?.pending_device_ids?.length ?? 0;
  const failed = convergence ? Object.keys(convergence.device_errors ?? {}).length : 0;
  const business = convergence?.business_health ?? '';
  const converged =
    latest.apply_status === 'applied' &&
    convergence?.device_apply_status === 'applied' &&
    awaiting === 0 &&
    failed === 0 &&
    !hasHubRecoveryError(convergence?.hub_recovery_error ?? null) &&
    business !== 'failed' &&
    business !== 'unhealthy';
  return {
    number: latest.revision,
    applyStatus: latest.apply_status,
    converged,
    awaitingDevices: awaiting,
    failedDevices: failed,
    hubRecoveryError: convergence?.hub_recovery_error ?? null,
  };
}

/** A non-empty hub recovery error means the hub plan is not what the revision expects. */
function hasHubRecoveryError(error: string | null): boolean {
  return error !== null && error.length > 0;
}

function diagnosticsOverview(report: DiagnosticsReport | null): DiagnosticsOverview {
  if (!report) {
    return {
      run: false,
      checkedAt: null,
      total: 0,
      pass: 0,
      fail: 0,
      warning: 0,
      unavailable: 0,
      notApplicable: 0,
    };
  }
  const byStatus = (status: string) => count(report.checks, (c) => c.status === status);
  return {
    run: true,
    checkedAt: report.checked_at,
    total: report.checks.length,
    pass: byStatus('pass'),
    fail: byStatus('fail'),
    warning: byStatus('warning'),
    unavailable: byStatus('unavailable'),
    notApplicable: byStatus('not_applicable'),
  };
}

/** Derive a single, explainable health level from concrete evidence. */
function overallHealth(o: Omit<Overview, 'health'>): HealthLevel {
  if (
    o.revision.applyStatus === 'failed' ||
    o.revision.failedDevices > 0 ||
    o.revision.hubRecoveryError !== null ||
    o.diagnostics.fail > 0 ||
    o.probes.unhealthy > 0 ||
    o.tasks.failed > 0
  ) {
    return 'critical';
  }
  if (
    o.pendingRegistrations > 0 ||
    o.revision.awaitingDevices > 0 ||
    o.revision.applyStatus === 'pending' ||
    o.revision.applyStatus === 'applying' ||
    o.revision.applyStatus === 'rollback_pending' ||
    o.diagnostics.warning > 0 ||
    o.diagnostics.unavailable > 0 ||
    o.devices.offline > 0 ||
    o.tasks.inFlight > 0
  ) {
    return 'warning';
  }
  return 'healthy';
}

export function computeOverview(input: DashboardInput): Overview {
  const activeDevices = input.devices.filter((d) => d.status === 'active');
  const devices: DeviceOverview = {
    total: input.devices.length,
    active: activeDevices.length,
    online: count(activeDevices, (d) => d.online_state === 'online'),
    tunnelOnly: count(activeDevices, (d) => d.online_state === 'tunnel_only'),
    offline: count(activeDevices, (d) => d.online_state === 'offline'),
    withDirectLink: count(activeDevices, (d) => d.direct_links.some((l) => l.link_state === 'direct')),
    relayOnly: count(activeDevices, (d) => d.direct_links.length === 0),
  };
  const revision = revisionOverview(input.revisions);
  const tasks: TaskOverview = {
    failed: count(input.tasks, (t) => t.state === 'failed'),
    inFlight: count(input.tasks, (t) =>
      t.state === 'assigned' || t.state === 'acked' || t.state === 'running',
    ),
    awaitingConfirmation: count(input.tasks, (t) => t.state === 'done' && t.confirmed_at === null),
  };
  const probes = {
    total: input.probes.length,
    healthy: count(input.probes, (p) => p.last_state === 'healthy'),
    unhealthy: count(input.probes, (p) => p.last_state === 'unreachable'),
  };
  const partial: Omit<Overview, 'health'> = {
    devices,
    pendingRegistrations: input.registrations.length,
    revision,
    tasks,
    diagnostics: diagnosticsOverview(input.diagnostics),
    probes,
  };
  return { ...partial, health: overallHealth(partial) };
}

/** How many percent of checks produced an actionable result (pass or fail). */
export function diagnosticsCoverage(d: DiagnosticsOverview): number {
  if (d.total === 0) return 0;
  return Math.round(((d.pass + d.fail) / d.total) * 100);
}
