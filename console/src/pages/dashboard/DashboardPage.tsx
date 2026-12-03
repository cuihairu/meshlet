import { useCallback, useEffect, useMemo, useState } from 'react';
import { Button, Tag, Tooltip } from 'antd';
import { Link } from 'react-router-dom';
import { api, ApiError } from '../../api';
import { NoNetworkSelected } from '../../components/NoNetworkSelected';
import { useLanguage, type Translate } from '../../i18n/language-context';
import { useNetwork } from '../../network-context';
import { formatTime } from '../../lib/format';
import { tagColor } from '../../lib/status-tag';
import {
  computeOverview,
  diagnosticsCoverage,
  type DashboardInput,
  type HealthLevel,
  type Overview,
} from './dashboard-utils';

const EMPTY_INPUT: DashboardInput = {
  devices: [],
  registrations: [],
  revisions: [],
  tasks: [],
  diagnostics: null,
  probes: [],
};

const REFRESH_MS = 15_000;

/** A single actionable row in the "needs attention" queue. */
interface AttentionItem {
  key: string;
  severity: 'critical' | 'warning' | 'info';
  title: string;
  detail: string;
  to: string;
  actionLabel?: string;
  onAction?: () => void;
}

export function DashboardPage() {
  const { selectedNetwork, networks } = useNetwork();
  const { t } = useLanguage();
  const [input, setInput] = useState<DashboardInput>(EMPTY_INPUT);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'diagnostics' | 'revision' | null>(null);
  const [reloadToken, setReloadToken] = useState(0);

  const load = useCallback(async (networkId: string) => {
    const [devices, registrations, revisions, tasks, probes, diagnostics] = await Promise.all([
      api.listDevices(networkId),
      api.listRegistrations(networkId),
      api.listRevisions(networkId),
      api.listTasks(networkId),
      api.listPublishProbes(networkId),
      // A network that never ran diagnostics returns 404 — that is "not run",
      // not a failure of the whole overview.
      api.getDiagnostics(networkId).catch((e: unknown) => {
        if (e instanceof ApiError && e.status === 404) return null;
        throw e;
      }),
    ]);
    return { devices, registrations, revisions, tasks, probes, diagnostics };
  }, []);

  const networkId = selectedNetwork?.id ?? null;
  useEffect(() => {
    if (!networkId) {
      setInput(EMPTY_INPUT);
      setLoading(false);
      return;
    }
    let alive = true;
    setLoading(true);
    load(networkId)
      .then((next) => {
        if (!alive) return;
        setInput(next);
        setError(null);
      })
      .catch((e: unknown) => {
        if (alive) setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [networkId, load, reloadToken]);

  // A monitoring surface must stay fresh without the user guessing when to
  // reload. Domain pages keep their own fetch semantics — this is overview-only.
  useEffect(() => {
    if (!networkId) return;
    const timer = window.setInterval(() => setReloadToken((n) => n + 1), REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [networkId]);

  const overview = useMemo(() => computeOverview(input), [input]);

  const reload = () => setReloadToken((n) => n + 1);

  const runDiagnostics = async () => {
    if (!networkId) return;
    setBusy('diagnostics');
    setError(null);
    try {
      await api.runDiagnostics(networkId);
      reload();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    } finally {
      setBusy(null);
    }
  };

  const applyLatest = async () => {
    if (!networkId || overview.revision.number === null) return;
    setBusy('revision');
    setError(null);
    try {
      await api.applyRevision(networkId, overview.revision.number);
      reload();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    } finally {
      setBusy(null);
    }
  };

  if (!selectedNetwork) {
    return (
      <div className="panel">
        <h1>{t('page.dashboard')}</h1>
        <NoNetworkSelected />
      </div>
    );
  }

  const attention = buildAttention(overview, input, t, {
    applyLatest,
    runDiagnostics,
  });

  return (
    <div className="panel dashboard">
      <div className="dash-head">
        <div>
          <h1>{t('page.dashboard')}</h1>
          <p className="muted">
            {selectedNetwork.name} · <code>{selectedNetwork.overlay_cidr}</code>
          </p>
        </div>
        <div className="dash-head-actions">
          <Button onClick={reload} loading={loading}>
            {t('dashboard.refresh')}
          </Button>
          <Button type="primary" onClick={runDiagnostics} loading={busy === 'diagnostics'}>
            {t('dashboard.runDiagnostics')}
          </Button>
        </div>
      </div>

      <HealthBanner overview={overview} health={overview.health} t={t} />

      {error && <p className="error">{error}</p>}

      <section className="dash-kpis" aria-label={t('dashboard.kpiSection')}>
        <KpiCard
          label={t('dashboard.kpiDevices')}
          value={`${overview.devices.online} / ${overview.devices.active}`}
          hint={t('dashboard.kpiDevicesHint', {
            offline: String(overview.devices.offline),
            tunnel: String(overview.devices.tunnelOnly),
          })}
          tone={overview.devices.offline > 0 ? 'warn' : 'good'}
          to="/devices"
        />
        <KpiCard
          label={t('dashboard.kpiPending')}
          value={String(overview.pendingRegistrations)}
          hint={t('dashboard.kpiPendingHint')}
          tone={overview.pendingRegistrations > 0 ? 'warn' : 'neutral'}
          to="/access"
        />
        <KpiCard
          label={t('dashboard.kpiRevision')}
          value={
            overview.revision.number === null
              ? '—'
              : `#${overview.revision.number}`
          }
          hint={
            overview.revision.applyStatus
              ? t('dashboard.kpiRevisionHint', { status: overview.revision.applyStatus })
              : t('dashboard.kpiRevisionNone')
          }
          tone={revisionTone(overview)}
          to="/networks"
        />
        <KpiCard
          label={t('dashboard.kpiDirect')}
          value={`${overview.devices.withDirectLink} / ${overview.devices.active}`}
          hint={t('dashboard.kpiDirectHint')}
          tone={overview.devices.active > 0 && overview.devices.withDirectLink === 0 ? 'warn' : 'neutral'}
          to="/topology"
        />
        <KpiCard
          label={t('dashboard.kpiDiagnostics')}
          value={
            overview.diagnostics.run
              ? `${overview.diagnostics.pass}/${overview.diagnostics.total}`
              : '—'
          }
          hint={
            overview.diagnostics.run
              ? t('dashboard.kpiDiagnosticsHint', {
                  coverage: String(diagnosticsCoverage(overview.diagnostics)),
                })
              : t('dashboard.kpiDiagnosticsNone')
          }
          tone={
            !overview.diagnostics.run
              ? 'neutral'
              : overview.diagnostics.fail > 0
                ? 'bad'
                : overview.diagnostics.warning > 0
                  ? 'warn'
                  : 'good'
          }
          to="/diagnostics"
        />
        <KpiCard
          label={t('dashboard.kpiProbes')}
          value={String(overview.probes.healthy)}
          hint={t('dashboard.kpiProbesHint', {
            unhealthy: String(overview.probes.unhealthy),
            total: String(overview.probes.total),
          })}
          tone={overview.probes.unhealthy > 0 ? 'bad' : 'neutral'}
          to="/publish"
        />
      </section>

      <div className="dash-columns">
        <section className="dash-attention">
          <h2>{t('dashboard.attentionTitle')}</h2>
          {attention.length === 0 ? (
            <p className="dash-empty">{t('dashboard.attentionEmpty')}</p>
          ) : (
            <ul className="attention-list">
              {attention.map((item) => (
                <li key={item.key} className={`attention-item severity-${item.severity}`}>
                  <span className="attention-dot" aria-hidden="true" />
                  <div className="attention-body">
                    <strong>{item.title}</strong>
                    <span className="muted">{item.detail}</span>
                  </div>
                  {item.onAction && item.actionLabel ? (
                    <Button
                      size="small"
                      onClick={item.onAction}
                      loading={busy !== null}
                    >
                      {item.actionLabel}
                    </Button>
                  ) : (
                    <Link className="attention-link" to={item.to}>
                      {t('dashboard.open')}
                    </Link>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="dash-snapshot">
          <h2>{t('dashboard.snapshotTitle')}</h2>
          <dl className="dash-facts">
            <div>
              <dt>{t('dashboard.networkCount')}</dt>
              <dd>{networks.length}</dd>
            </div>
            <div>
              <dt>{t('dashboard.currentRevision')}</dt>
              <dd>
                {overview.revision.number === null
                  ? '—'
                  : `#${overview.revision.number}`}
              </dd>
            </div>
            <div>
              <dt>{t('dashboard.revisionStatus')}</dt>
              <dd>
                {overview.revision.applyStatus ? (
                  <Tag color={tagColor(overview.revision.applyStatus)}>
                    {overview.revision.applyStatus}
                  </Tag>
                ) : (
                  '—'
                )}
              </dd>
            </div>
            <div>
              <dt>{t('dashboard.diagnosticsAt')}</dt>
              <dd>{formatTime(overview.diagnostics.checkedAt)}</dd>
            </div>
          </dl>

          <DistributionBar
            label={t('dashboard.deviceMix')}
            segments={[
              { label: t('dashboard.online'), value: overview.devices.online, tone: 'good' },
              { label: t('dashboard.tunnelOnly'), value: overview.devices.tunnelOnly, tone: 'warn' },
              { label: t('dashboard.offline'), value: overview.devices.offline, tone: 'bad' },
            ]}
            total={overview.devices.active}
          />
          {overview.diagnostics.run && (
            <DistributionBar
              label={t('dashboard.checkMix')}
              segments={[
                { label: t('diagnostics.statusPass'), value: overview.diagnostics.pass, tone: 'good' },
                { label: t('diagnostics.statusFail'), value: overview.diagnostics.fail, tone: 'bad' },
                { label: t('diagnostics.statusWarning'), value: overview.diagnostics.warning, tone: 'warn' },
                {
                  label: t('diagnostics.statusUnavailable'),
                  value: overview.diagnostics.unavailable,
                  tone: 'muted',
                },
              ]}
              total={overview.diagnostics.total}
            />
          )}
        </section>
      </div>

      <section className="dash-shortcuts">
        <h2>{t('dashboard.shortcuts')}</h2>
        <div className="shortcut-grid">
          <Shortcut to="/networks" label={t('nav.networks')} hint={t('dashboard.shortcutNetworks')} />
          <Shortcut to="/access" label={t('nav.access')} hint={t('dashboard.shortcutAccess')} />
          <Shortcut to="/devices" label={t('nav.devices')} hint={t('dashboard.shortcutDevices')} />
          <Shortcut to="/publish" label={t('nav.publish')} hint={t('dashboard.shortcutPublish')} />
          <Shortcut to="/topology" label={t('nav.topology')} hint={t('dashboard.shortcutTopology')} />
          <Shortcut to="/diagnostics" label={t('nav.diagnostics')} hint={t('dashboard.shortcutDiagnostics')} />
        </div>
      </section>
    </div>
  );
}

type T = Translate;

function HealthBanner({
  overview,
  health,
  t,
}: {
  overview: Overview;
  health: HealthLevel;
  t: T;
}) {
  const title =
    health === 'healthy'
      ? t('dashboard.healthHealthy')
      : health === 'warning'
        ? t('dashboard.healthWarning')
        : t('dashboard.healthCritical');
  const detail = t('dashboard.healthDetail', {
    online: String(overview.devices.online),
    active: String(overview.devices.active),
    pending: String(overview.pendingRegistrations),
    attention: String(
      Number(overview.revision.applyStatus === 'applied' ? 0 : 1) +
        overview.pendingRegistrations +
        overview.tasks.failed +
        overview.diagnostics.fail,
    ),
  });
  return (
    <div className={`health-banner health-${health}`} role="status">
      <span className="health-mark" aria-hidden="true" />
      <div>
        <strong>{title}</strong>
        <span className="muted">{detail}</span>
      </div>
    </div>
  );
}

function revisionTone(overview: Overview): 'good' | 'warn' | 'bad' | 'neutral' {
  const status = overview.revision.applyStatus;
  if (!status) return 'neutral';
  if (status === 'failed' || status === 'rollback_pending') return 'bad';
  if (status !== 'applied' || overview.revision.awaitingDevices > 0) return 'warn';
  return 'good';
}

function buildAttention(
  overview: Overview,
  input: DashboardInput,
  t: T,
  actions: {
    applyLatest: () => void;
    runDiagnostics: () => void;
  },
): AttentionItem[] {
  const items: AttentionItem[] = [];
  const latest = input.revisions.at(-1);

  if (overview.revision.applyStatus === 'failed' || overview.revision.failedDevices > 0) {
    items.push({
      key: 'revision-failed',
      severity: 'critical',
      title: t('dashboard.attentionRevisionFailed'),
      detail: latest?.error_summary ?? t('dashboard.attentionRevisionFailedHint'),
      to: '/networks',
    });
  }
  if (
    overview.revision.applyStatus === 'pending' ||
    overview.revision.applyStatus === 'applying' ||
    (overview.revision.number !== null && overview.revision.applyStatus === null)
  ) {
    items.push({
      key: 'revision-apply',
      severity: 'warning',
      title: t('dashboard.attentionRevisionApply', {
        revision: String(overview.revision.number ?? '—'),
      }),
      detail: t('dashboard.attentionRevisionApplyHint'),
      to: '/networks',
      actionLabel: t('revisions.apply'),
      onAction: actions.applyLatest,
    });
  }
  if (overview.revision.awaitingDevices > 0) {
    items.push({
      key: 'revision-awaiting',
      severity: 'warning',
      title: t('dashboard.attentionAwaiting', {
        count: String(overview.revision.awaitingDevices),
      }),
      detail: t('dashboard.attentionAwaitingHint'),
      to: '/networks',
    });
  }
  if (overview.revision.hubRecoveryError !== null) {
    items.push({
      key: 'hub-recovery',
      severity: 'critical',
      title: t('dashboard.attentionHubRecovery'),
      detail: overview.revision.hubRecoveryError,
      to: '/networks',
    });
  }
  if (overview.pendingRegistrations > 0) {
    items.push({
      key: 'registrations',
      severity: 'warning',
      title: t('dashboard.attentionRegistrations', {
        count: String(overview.pendingRegistrations),
      }),
      detail: t('dashboard.attentionRegistrationsHint'),
      to: '/access',
    });
  }
  if (overview.tasks.failed > 0) {
    items.push({
      key: 'tasks-failed',
      severity: 'critical',
      title: t('dashboard.attentionTasksFailed', { count: String(overview.tasks.failed) }),
      detail: t('dashboard.attentionTasksFailedHint'),
      to: '/devices',
    });
  }
  if (overview.tasks.awaitingConfirmation > 0) {
    items.push({
      key: 'tasks-confirm',
      severity: 'info',
      title: t('dashboard.attentionTasksConfirm', {
        count: String(overview.tasks.awaitingConfirmation),
      }),
      detail: t('dashboard.attentionTasksConfirmHint'),
      to: '/devices',
    });
  }
  if (overview.diagnostics.fail > 0) {
    const failed = input.diagnostics?.checks.filter((c) => c.status === 'fail') ?? [];
    items.push({
      key: 'diagnostics-fail',
      severity: 'critical',
      title: t('dashboard.attentionDiagnosticsFail', { count: String(overview.diagnostics.fail) }),
      detail: failed.map((c) => c.name).join(' · '),
      to: '/diagnostics',
    });
  }
  if (!overview.diagnostics.run) {
    items.push({
      key: 'diagnostics-never',
      severity: 'info',
      title: t('dashboard.attentionDiagnosticsNever'),
      detail: t('dashboard.attentionDiagnosticsNeverHint'),
      to: '/diagnostics',
      actionLabel: t('dashboard.runDiagnostics'),
      onAction: actions.runDiagnostics,
    });
  } else if (overview.diagnostics.unavailable > 0) {
    items.push({
      key: 'diagnostics-unavailable',
      severity: 'warning',
      title: t('dashboard.attentionUnavailable', {
        count: String(overview.diagnostics.unavailable),
      }),
      detail: t('dashboard.attentionUnavailableHint'),
      to: '/diagnostics',
    });
  }
  if (overview.probes.unhealthy > 0) {
    items.push({
      key: 'probes-unhealthy',
      severity: 'critical',
      title: t('dashboard.attentionProbes', { count: String(overview.probes.unhealthy) }),
      detail: t('dashboard.attentionProbesHint'),
      to: '/publish',
    });
  }
  if (overview.devices.offline > 0) {
    items.push({
      key: 'devices-offline',
      severity: 'warning',
      title: t('dashboard.attentionOffline', { count: String(overview.devices.offline) }),
      detail: t('dashboard.attentionOfflineHint'),
      to: '/devices',
    });
  }
  return items;
}

function KpiCard({
  label,
  value,
  hint,
  tone,
  to,
}: {
  label: string;
  value: string;
  hint: string;
  tone: 'good' | 'warn' | 'bad' | 'neutral';
  to: string;
}) {
  return (
    <Link to={to} className={`kpi-card kpi-${tone}`}>
      <span className="kpi-label">{label}</span>
      <span className="kpi-value">{value}</span>
      <span className="kpi-hint">{hint}</span>
    </Link>
  );
}

function Shortcut({ to, label, hint }: { to: string; label: string; hint: string }) {
  return (
    <Link to={to} className="shortcut-card">
      <strong>{label}</strong>
      <span className="muted">{hint}</span>
    </Link>
  );
}

type Segment = { label: string; value: number; tone: 'good' | 'warn' | 'bad' | 'muted' };

function DistributionBar({
  label,
  segments,
  total,
}: {
  label: string;
  segments: Segment[];
  total: number;
}) {
  const sum = segments.reduce((n, s) => n + s.value, 0);
  return (
    <div className="distribution">
      <div className="distribution-head">
        <span>{label}</span>
        <span className="muted">{total}</span>
      </div>
      <div className="distribution-track">
        {sum > 0 &&
          segments.map((s) =>
            s.value > 0 ? (
              <Tooltip key={s.label} title={`${s.label}: ${s.value}`}>
                <span
                  className={`distribution-seg seg-${s.tone}`}
                  style={{ width: `${(s.value / sum) * 100}%` }}
                />
              </Tooltip>
            ) : null,
          )}
      </div>
      <div className="distribution-legend">
        {segments.map((s) => (
          <span key={s.label}>
            <i className={`legend-dot seg-${s.tone}`} aria-hidden="true" />
            {s.label} {s.value}
          </span>
        ))}
      </div>
    </div>
  );
}

