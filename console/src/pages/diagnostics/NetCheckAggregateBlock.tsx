import { useEffect, useState } from 'react';
import { Tag } from 'antd';
import { api } from '../../api';
import type { NetCheckAggregate, NetCheckOverall } from '../../api';
import { useLanguage } from '../../i18n/language-context';
import type { MessageKey } from '../../i18n/en';

/** Overall → Tag color (mirrors NetCheckBlock's mapping). */
function overallColor(overall: string): 'success' | 'error' | 'warning' | 'default' {
  if (overall === 'healthy') return 'success';
  if (overall === 'down') return 'error';
  if (overall === 'degraded') return 'warning';
  return 'default';
}

const OVERALL_KEY: Record<NetCheckOverall, MessageKey> = {
  healthy: 'diagnostics.netcheckHealthy',
  degraded: 'diagnostics.netcheckDegraded',
  down: 'diagnostics.netcheckDown',
  unknown: 'diagnostics.netcheckUnknown',
};

const OVERALL_ORDER: NetCheckOverall[] = ['down', 'degraded', 'healthy', 'unknown'];

/**
 * NET-DIAG-3: layered fault statistics aggregated across every device of the
 * network — overall distribution, which findings keep co-occurring with
 * unhealthy runs (ranked), per-device score rollups and a day-bucketed
 * timeline. An empty ledger shows an explicit empty state (no data ≠ an error).
 */
export function NetCheckAggregateBlock({ networkId }: { networkId: string }) {
  const [agg, setAgg] = useState<NetCheckAggregate | null>(null);
  const { t } = useLanguage();

  useEffect(() => {
    api.getNetcheckAggregate(networkId).then(setAgg).catch(() => setAgg(null));
  }, [networkId]);

  if (!agg) return null;

  return (
    <div className="netcheck-agg">
      <h2>{t('diagnostics.netcheckAggTitle')}</h2>
      {agg.total_runs === 0 && agg.devices.length === 0 && (
        <p className="muted">{t('diagnostics.netcheckAggEmpty')}</p>
      )}
      {agg.total_runs > 0 && (
        <>
          <p className="muted">
            {t('diagnostics.netcheckAggRunsLabel', { runs: String(agg.total_runs) })}
          </p>

          {/* overall distribution */}
          <h3>{t('diagnostics.netcheckAggOverall')}</h3>
          <div className="netcheck-agg-overall">
            {OVERALL_ORDER.filter((o) => agg.overall_counts[o]).map((o) => (
              <Tag key={o} color={overallColor(o)}>
                {t(OVERALL_KEY[o])} {agg.overall_counts[o]}
              </Tag>
            ))}
          </div>

          {/* findings ranked by unhealthy co-occurrence */}
          <h3>{t('diagnostics.netcheckAggFindings')}</h3>
          {agg.findings.length === 0 ? (
            <p className="muted">{t('diagnostics.netcheckAggNoFindings')}</p>
          ) : (
            <table className="direct-peers">
              <thead>
                <tr>
                  <th>{t('diagnostics.netcheckAggFinding')}</th>
                  <th>{t('diagnostics.netcheckAggUnhealthy')}</th>
                  <th>{t('diagnostics.netcheckAggHealthy')}</th>
                  <th>{t('diagnostics.netcheckAggDevices')}</th>
                </tr>
              </thead>
              <tbody>
                {agg.findings.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <Tag color={f.severity === 'fault' ? 'error' : f.severity === 'warn' ? 'warning' : 'default'}>
                        {f.severity}
                      </Tag>{' '}
                      {f.title}
                    </td>
                    <td className="mono">{f.unhealthy_runs}</td>
                    <td className="mono">{f.healthy_runs}</td>
                    <td className="mono">{f.devices}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}

      {agg.devices.length > 0 && (
        <>
          <h3>{t('diagnostics.netcheckAggDevices')}</h3>
          <table className="direct-peers">
            <thead>
              <tr>
                <th>{t('diagnostics.netcheckAggDevice')}</th>
                <th>{t('diagnostics.netcheckAggLatest')}</th>
                <th>{t('diagnostics.netcheckAggAvg')}</th>
                <th>{t('diagnostics.netcheckAggRuns')}</th>
              </tr>
            </thead>
            <tbody>
              {agg.devices.map((d) => (
                <tr key={d.device_id}>
                  <td>
                    {d.name || d.device_id}
                    {/* Deleted devices keep their history (the ledger has no
                        FK) but are labeled — never shown as live members. */}
                    {!d.registered && (
                      <>
                        {' '}
                        <Tag color="default">{t('diagnostics.netcheckAggRemoved')}</Tag>
                      </>
                    )}
                  </td>
                  <td>
                    <Tag color={overallColor(d.latest_overall)}>{t(OVERALL_KEY[d.latest_overall] ?? 'diagnostics.netcheckUnknown')}</Tag>{' '}
                    <span className="mono">{d.latest_score}</span>
                  </td>
                  <td className="mono">{d.runs > 0 ? d.avg_score.toFixed(0) : '—'}</td>
                  <td className="mono">{d.runs}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {agg.timeline.length > 0 && (
        <>
          <h3>{t('diagnostics.netcheckAggTimeline')}</h3>
          <table className="direct-peers">
            <thead>
              <tr>
                <th>{t('diagnostics.netcheckAggDay')}</th>
                <th>{t('diagnostics.netcheckAggAvg')}</th>
                <th>{t('diagnostics.netcheckAggMin')}</th>
                <th>{t('diagnostics.netcheckAggRuns')}</th>
              </tr>
            </thead>
            <tbody>
              {agg.timeline.map((b) => (
                <tr key={b.day}>
                  <td className="mono">{b.day}</td>
                  <td className="mono">{b.avg_score.toFixed(0)}</td>
                  <td className="mono">{b.min_score}</td>
                  <td className="mono">{b.runs}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}
