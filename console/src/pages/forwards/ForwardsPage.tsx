import { Button } from 'antd';
import { NoNetworkSelected } from '../../components/NoNetworkSelected';
import { PageHeader } from '../../components/PageHeader';
import { useLanguage } from '../../i18n/language-context';
import { useNetwork } from '../../network-context';
import { HostForwardsSection } from '../devices/HostForwardsSection';

/** /forwards — host forwards as a standalone page (promoted from the devices page). */
export function ForwardsPage() {
  const { selectedNetwork, refresh } = useNetwork();
  const { t } = useLanguage();
  if (!selectedNetwork) return <NoNetworkSelected />;
  return (
    <div className="panel">
      <PageHeader
        title={t('page.forwards')}
        subtitle={t('page.subtitle.forwards')}
        code={selectedNetwork.overlay_cidr}
        actions={
          <Button onClick={refresh}>{t('dashboard.refresh')}</Button>
        }
      />
      <HostForwardsSection networkId={selectedNetwork.id} onChanged={refresh} />
    </div>
  );
}
