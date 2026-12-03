import { Button } from 'antd';
import { PageHeader } from '../../components/PageHeader';
import { useNetwork } from '../../network-context';
import { useLanguage } from '../../i18n/language-context';
import { NetworkDetail } from './NetworkDetail';
import { NetworksPanel } from './NetworksPanel';

/** /networks — network list, create, detail header, routes, revisions. */
export function NetworksPage() {
  const { selectedNetwork, select, refresh, loading } = useNetwork();
  const { t } = useLanguage();
  return (
    <div className="panel">
      <PageHeader
        title={t('page.networks')}
        subtitle={t('page.subtitle.networks')}
        code={selectedNetwork?.overlay_cidr}
        actions={
          <Button onClick={refresh} loading={loading}>
            {t('dashboard.refresh')}
          </Button>
        }
      />
      <NetworksPanel />
      {selectedNetwork && (
        <NetworkDetail
          network={selectedNetwork}
          onClose={() => select(null)}
          onChanged={refresh}
        />
      )}
    </div>
  );
}
