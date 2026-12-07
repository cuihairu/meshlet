import { Tag } from 'antd';
import type { NetCheckFinding, NetCheckVerdict } from '../../api';
import { useLanguage } from '../../i18n/language-context';
import type { MessageKey } from '../../i18n/en';

/** Overall verdict → antd Tag color (mirrors status-tag vocabulary). */
function overallColor(overall: string): 'success' | 'error' | 'warning' | 'default' {
  if (overall === 'healthy') return 'success';
  if (overall === 'down') return 'error';
  if (overall === 'degraded') return 'warning';
  return 'default'; // unknown
}

const SEVERITY_COLOR: Record<string, 'error' | 'warning' | 'default'> = {
  fault: 'error',
  warn: 'warning',
  info: 'default',
};

const OVERALL_KEY: Record<string, MessageKey> = {
  healthy: 'diagnostics.netcheckHealthy',
  degraded: 'diagnostics.netcheckDegraded',
  down: 'diagnostics.netcheckDown',
  unknown: 'diagnostics.netcheckUnknown',
};

const SEVERITY_KEY: Record<string, MessageKey> = {
  info: 'diagnostics.netcheckSevInfo',
  warn: 'diagnostics.netcheckSevWarn',
  fault: 'diagnostics.netcheckSevFault',
};

/**
 * NET-DIAG-2: render one device's netcheck verdict — an overall verdict with a
 * 0–100 explainable score and named findings, each carrying its cause and a
 * targeted remediation. Absent verdict = the agent snapshot predates netcheck.
 */
export function NetCheckBlock({ verdict }: { verdict: NetCheckVerdict }) {
  const { t } = useLanguage();
  const probesRan = verdict.probes != null;

  return (
    <section className="netcheck">
      <h4>
        {t('diagnostics.netcheckTitle')}{' '}
        <Tag color={overallColor(verdict.overall)}>
          {OVERALL_KEY[verdict.overall] ? t(OVERALL_KEY[verdict.overall]) : verdict.overall}
        </Tag>
        <span className="netcheck-score">{t('diagnostics.netcheckScore', { score: String(verdict.score) })}</span>
      </h4>

      {verdict.findings.length === 0 ? (
        <p className="muted">{t('diagnostics.netcheckNoFindings')}</p>
      ) : (
        <ul className="netcheck-findings">
          {verdict.findings.map((f) => (
            <NetCheckFindingItem key={f.id} finding={f} />
          ))}
        </ul>
      )}

      {probesRan && verdict.probes && (
        <NetCheckProbesLine probes={verdict.probes} />
      )}
    </section>
  );
}

function NetCheckFindingItem({ finding }: { finding: NetCheckFinding }) {
  const { t } = useLanguage();
  return (
    <li className="netcheck-finding">
      <Tag color={SEVERITY_COLOR[finding.severity] ?? 'default'}>
        {SEVERITY_KEY[finding.severity] ? t(SEVERITY_KEY[finding.severity]) : finding.severity}
      </Tag>
      <strong>{finding.title}</strong>
      {finding.cause ? <div className="muted">{t('diagnostics.netcheckCause')}{finding.cause}</div> : null}
      {finding.remediation ? (
        <div className="diag-suggestion">{t('diagnostics.netcheckRemedy')}{finding.remediation}</div>
      ) : null}
    </li>
  );
}

function NetCheckProbesLine({ probes }: { probes: NonNullable<NetCheckVerdict['probes']> }) {
  const { t } = useLanguage();
  const legs = [
    { label: t('diagnostics.netcheckGateway'), ok: probes.gateway_ok, target: probes.gateway },
    { label: t('diagnostics.netcheckPublic'), ok: probes.public_ok, target: probes.public_target },
    { label: t('diagnostics.netcheckDns'), ok: probes.dns_ok, target: probes.dns_target },
  ];
  return (
    <p className="muted mono netcheck-probes">
      {legs
        .filter((leg) => leg.ok != null)
        .map((leg) => {
          const mark = leg.ok ? '✓' : '✗';
          return `${leg.label} ${mark}${leg.target ? ` (${leg.target})` : ''}`;
        })
        .join(' · ')}
    </p>
  );
}
