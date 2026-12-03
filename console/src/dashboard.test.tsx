import { describe, expect, it } from 'vitest';
import type {
  ConfigRevision,
  Device,
  DeviceRegistration,
  DiagnosticsReport,
  PublishProbe,
  Task,
} from './api';
import {
  computeOverview,
  diagnosticsCoverage,
  type DashboardInput,
} from './pages/dashboard/dashboard-utils';

function device(over: Partial<Device> = {}): Device {
  return {
    id: 'dev-1',
    network_id: 'net-1',
    name: 'edge',
    virtual_ipv4: '10.240.0.2',
    public_key: 'pk',
    fingerprint: 'fp',
    status: 'active',
    created_at: '2026-01-01T00:00:00Z',
    last_seen_at: '2026-01-01T00:00:00Z',
    online_state: 'online',
    presence_source: 'agent_report',
    dataplane_evidence: null,
    approved_at: null,
    direct_links: [],
    diagnostics: null,
    observed_endpoint: null,
    public_endpoint: null,
    ...over,
  };
}

function revision(over: Partial<ConfigRevision> = {}): ConfigRevision {
  return {
    network_id: 'net-1',
    revision: 1,
    desired_config_hash: 'abc',
    apply_status: 'applied',
    created_at: '2026-01-01T00:00:00Z',
    applied_at: '2026-01-01T00:00:10Z',
    error_summary: null,
    convergence: {
      device_apply_status: 'applied',
      pending_device_ids: [],
      device_errors: {},
      hub_recovery_error: null,
      business_health: 'healthy',
    },
    ...over,
  };
}

function report(checks: Array<Partial<DiagnosticsReport['checks'][number]>>): DiagnosticsReport {
  return {
    network_id: 'net-1',
    checked_at: '2026-01-01T00:00:00Z',
    checks: checks.map((c, i) => ({
      id: `check-${i}`,
      name: `Check ${i}`,
      layer: 'tunnel',
      status: 'pass',
      detail: '',
      suggestion: '',
      ...c,
    })),
  };
}

function input(over: Partial<DashboardInput> = {}): DashboardInput {
  return {
    devices: [],
    registrations: [],
    revisions: [],
    tasks: [],
    diagnostics: null,
    probes: [],
    ...over,
  };
}

describe('computeOverview', () => {
  it('does not count tunnel_only or offline devices as online', () => {
    const o = computeOverview(
      input({
        devices: [
          device({ id: 'a', online_state: 'online' }),
          device({ id: 'b', online_state: 'tunnel_only' }),
          device({ id: 'c', online_state: 'offline' }),
          device({ id: 'd', status: 'revoked', online_state: 'offline' }),
        ],
      }),
    );
    expect(o.devices).toMatchObject({ total: 4, active: 3, online: 1, tunnelOnly: 1, offline: 1 });
    expect(o.health).toBe('warning');
  });

  it('counts direct links from report rows and flags relay-only devices', () => {
    const o = computeOverview(
      input({
        devices: [
          device({
            id: 'a',
            direct_links: [
              {
                public_key: 'pk-b',
                virtual_ipv4: '10.240.0.3',
                link_state: 'direct',
                last_handshake_age_secs: 3,
              },
            ],
          }),
          device({ id: 'b' }),
        ],
      }),
    );
    expect(o.devices.withDirectLink).toBe(1);
    expect(o.devices.relayOnly).toBe(1);
  });

  it('uses the latest revision and separates awaiting receipts from errors', () => {
    const o = computeOverview(
      input({
        revisions: [
          revision({ revision: 1 }),
          revision({
            revision: 2,
            apply_status: 'applying',
            convergence: {
              device_apply_status: 'pending',
              pending_device_ids: ['dev-a', 'dev-b'],
              device_errors: { 'dev-c': 'no route' },
              hub_recovery_error: null,
              business_health: '',
            },
          }),
        ],
      }),
    );
    expect(o.revision).toMatchObject({
      number: 2,
      applyStatus: 'applying',
      converged: false,
      awaitingDevices: 2,
      failedDevices: 1,
    });
  });

  it('marks a hub recovery error as critical', () => {
    const o = computeOverview(
      input({
        revisions: [
          revision({
            convergence: {
              device_apply_status: 'applied',
              pending_device_ids: [],
              device_errors: {},
              hub_recovery_error: 'kernel drift',
              business_health: 'healthy',
            },
          }),
        ],
      }),
    );
    expect(o.revision.converged).toBe(false);
    expect(o.health).toBe('critical');
  });

  it('treats a missing diagnostics snapshot as not run, never as pass', () => {
    const o = computeOverview(input());
    expect(o.diagnostics).toMatchObject({ run: false, total: 0, pass: 0 });
    expect(diagnosticsCoverage(o.diagnostics)).toBe(0);
  });

  it('counts diagnostics by status and derives coverage from actionable checks', () => {
    const o = computeOverview(
      input({
        diagnostics: report([
          { status: 'pass' },
          { status: 'pass' },
          { status: 'fail' },
          { status: 'warning' },
          { status: 'unavailable' },
        ]),
      }),
    );
    expect(o.diagnostics).toMatchObject({
      run: true,
      total: 5,
      pass: 2,
      fail: 1,
      warning: 1,
      unavailable: 1,
    });
    expect(diagnosticsCoverage(o.diagnostics)).toBe(60);
    expect(o.health).toBe('critical');
  });

  it('surfaces failed tasks, unreachable probes and pending registrations', () => {
    const failed: Task = {
      id: 'task-1',
      network_id: 'net-1',
      target_device_id: 'dev-1',
      cmd: 'echo hi',
      workdir: null,
      timeout_secs: null,
      state: 'failed',
      retry_limit: 0,
      result_ref: null,
      exit_code: 1,
      log_tail: 'boom',
      confirmed_at: null,
      rejected_at: null,
      parent_task_id: null,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:01Z',
    };
    const probe: PublishProbe = {
      id: 'p-1',
      network_id: 'net-1',
      device_id: 'dev-1',
      target_kind: 'http',
      address: '127.0.0.1:8080',
      path: '/',
      expected_status: 200,
      timeout_secs: 3,
      interval_secs: 30,
      enabled: true,
      last_state: 'unreachable',
      last_checked_at: null,
      last_detail: null,
      created_at: '2026-01-01T00:00:00Z',
      revision_id: 1,
    };
    const pending: DeviceRegistration = {
      id: 'reg-1',
      network_id: 'net-1',
      name: 'new-device',
      platform: 'linux',
      public_key: 'pk-new',
      requested_at: '2026-01-01T00:00:00Z',
      last_report_at: null,
      dataplane_evidence: null,
    };
    const o = computeOverview(input({ devices: [device()], tasks: [failed], probes: [probe], registrations: [pending] }));
    expect(o.tasks.failed).toBe(1);
    expect(o.probes.unhealthy).toBe(1);
    expect(o.pendingRegistrations).toBe(1);
    expect(o.health).toBe('critical');
  });

  it('reports healthy only when every signal is clean', () => {
    const o = computeOverview(
      input({
        devices: [device()],
        revisions: [revision()],
        diagnostics: report([{ status: 'pass' }]),
      }),
    );
    expect(o.revision.converged).toBe(true);
    expect(o.health).toBe('healthy');
  });
});
