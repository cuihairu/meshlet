import { Button } from 'antd';
import { NoNetworkSelected } from '../../components/NoNetworkSelected';
import { PageHeader } from '../../components/PageHeader';
import { useLanguage } from '../../i18n/language-context';
import { useNetwork } from '../../network-context';
// The section stays in its original module path: tests import it there, and
// moving the file would break them for no functional gain. The route, however,
// belongs under "Network & services", not "Diagnostics".
import { PublishSection } from '../diagnostics/PublishSection';

/** /publish — L4 / HTTP / DNS / probes, split out of the diagnostics page. */
export function PublishPage() {
  const { selectedNetwork, refresh } = useNetwork();
  const { t } = useLanguage();
  if (!selectedNetwork) return <NoNetworkSelected />;
  return (
    <div className="panel">
      <PageHeader
        title={t('page.publish')}
        subtitle={t('page.subtitle.publish')}
        code={selectedNetwork.overlay_cidr}
        actions={
          <Button onClick={refresh}>{t('dashboard.refresh')}</Button>
        }
      />
      <PublishSection networkId={selectedNetwork.id} onChanged={refresh} />
    </div>
  );
}
