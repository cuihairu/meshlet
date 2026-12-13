import { Button, Popconfirm, Switch, Tag } from 'antd';
import { useState } from 'react';
import { api, ApiError, type Network } from '../../api';
import { useLanguage } from '../../i18n/language-context';
import { tagColor } from '../../lib/status-tag';
import { RevisionsSection } from './RevisionsSection';
import { RoutesSection } from './RoutesSection';

export function NetworkDetail({
  network,
  onClose,
  onChanged,
}: {
  network: Network;
  onClose: () => void;
  onChanged?: () => void;
}) {
  const { t } = useLanguage();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // ADR-015 full tunnel: all device traffic egresses through the hub. The
  // switch records a revision either way, so the flip is confirmed first.
  const setFullTunnel = async (next: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.setNetworkFullTunnel(network.id, next);
      setNotice(
        t('networks.fullTunnelNotice', {
          state: next ? t('networks.fullTunnelOn') : t('networks.fullTunnelOff'),
          revision: String(res.revision.revision_id),
          status: res.revision.apply_status,
        }),
      );
      onChanged?.();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="detail">
      <h2>
        {network.name} <code>{network.overlay_cidr}</code>
        <Button type="link" onClick={onClose}>
          {t('networks.close')}
        </Button>
      </h2>
      <p className="muted">
        {t('networks.currentRevision', {
          revision_id: String(network.revision_id),
        })}{' '}
        ·{' '}
        <Tag color={tagColor(network.apply_status)}>
          {t('revisions.hubStatus', { status: network.apply_status })}
        </Tag>
      </p>
      <p>
        <Popconfirm
          title={t(
            network.full_tunnel
              ? 'networks.fullTunnelDisableConfirm'
              : 'networks.fullTunnelEnableConfirm',
          )}
          onConfirm={() => setFullTunnel(!network.full_tunnel)}
        >
          <Switch
            size="small"
            checked={network.full_tunnel}
            loading={busy}
            checkedChildren={t('networks.fullTunnelOn')}
            unCheckedChildren={t('networks.fullTunnelOff')}
          />
        </Popconfirm>{' '}
        <span className="muted">{t('networks.fullTunnelHint')}</span>
      </p>
      {notice && <p className="muted">{notice}</p>}
      {error && <p className="error">{error}</p>}
      <div className="split">
        <RoutesSection
          networkId={network.id}
          overlayCidr={network.overlay_cidr}
          onChanged={onChanged}
        />
        <RevisionsSection key={network.id} networkId={network.id} />
      </div>
    </section>
  );
}
