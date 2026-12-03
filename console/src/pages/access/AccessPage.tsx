import { Button, Tabs } from 'antd';
import { NoNetworkSelected } from '../../components/NoNetworkSelected';
import { PageHeader } from '../../components/PageHeader';
import { useLanguage } from '../../i18n/language-context';
import { useNetwork } from '../../network-context';
import { BootstrapTokensSection } from './BootstrapTokensSection';
import { InvitesSection } from './InvitesSection';
import { RegistrationsSection } from './RegistrationsSection';
import { SegmentGrantsSection } from './SegmentGrantsSection';

/** /access — pending registrations, invites, bootstrap tokens, segment grants.
 *  The four domains are antd tabs; each panel keeps its own antd Table/Form. */
export function AccessPage() {
  const { selectedNetwork, refresh } = useNetwork();
  const { t } = useLanguage();
  if (!selectedNetwork) return <NoNetworkSelected />;
  const id = selectedNetwork.id;
  return (
    <div className="panel">
      <PageHeader
        title={t('page.access')}
        subtitle={t('page.subtitle.access')}
        code={selectedNetwork.overlay_cidr}
        actions={
          <Button onClick={refresh}>{t('dashboard.refresh')}</Button>
        }
      />
      <Tabs
        className="access-tabs"
        items={[
          {
            key: 'registrations',
            label: t('registrations.title'),
            children: <RegistrationsSection networkId={id} onChanged={refresh} />,
          },
          {
            key: 'invites',
            label: t('invites.title'),
            children: <InvitesSection networkId={id} />,
          },
          {
            key: 'bootstrap',
            label: t('bootstrap.title'),
            children: <BootstrapTokensSection networkId={id} />,
          },
          {
            key: 'segments',
            label: t('segments.title'),
            children: <SegmentGrantsSection networkId={id} onChanged={refresh} />,
          },
        ]}
      />
    </div>
  );
}
