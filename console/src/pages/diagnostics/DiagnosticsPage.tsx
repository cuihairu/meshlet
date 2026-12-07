import { NoNetworkSelected } from '../../components/NoNetworkSelected';
import { PageHeader } from '../../components/PageHeader';
import { useLanguage } from '../../i18n/language-context';
import { useNetwork } from '../../network-context';
import { DiagnosticsSection } from './DiagnosticsSection';
import { DirectPeersBlock } from './DirectPeersBlock';
import { NetCheckAggregateBlock } from './NetCheckAggregateBlock';
import { NetworkSnapshotBlock } from './NetworkSnapshotBlock';

/** /diagnostics — health checks, direct peers, netcheck aggregate and network snapshots. */
export function DiagnosticsPage() {
  const { selectedNetwork } = useNetwork();
  const { t } = useLanguage();
  if (!selectedNetwork) return <NoNetworkSelected />;
  const id = selectedNetwork.id;
  return (
    <div className="panel">
      <PageHeader
        title={t('page.diagnostics')}
        subtitle={t('page.subtitle.diagnostics')}
        code={selectedNetwork.overlay_cidr}
      />
      <div className="cols">
        <DiagnosticsSection networkId={id} />
        <div className="stack">
          <DirectPeersBlock networkId={id} />
          <NetCheckAggregateBlock networkId={id} />
          <NetworkSnapshotBlock networkId={id} />
        </div>
      </div>
    </div>
  );
}
