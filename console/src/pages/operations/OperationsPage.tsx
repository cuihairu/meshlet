import { useCallback, useEffect, useState } from 'react';
import { Button, Popconfirm, Select, Table, Tag } from 'antd';
import type { DefaultOptionType } from 'antd/es/select';
import { api, ApiError, type ApiToken, type BackupResult } from '../../api';
import { PageHeader } from '../../components/PageHeader';
import { useLanguage } from '../../i18n/language-context';
import { formatTime } from '../../lib/format';

/** /operations — backup and API token management (backend endpoints already exist). */
export function OperationsPage() {
  const { t } = useLanguage();
  const [backup, setBackup] = useState<BackupResult | null>(null);
  const [backupBusy, setBackupBusy] = useState(false);
  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [scope, setScope] = useState<'read' | 'write'>('read');
  const [rawToken, setRawToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadTokens = useCallback(() => {
    api
      .listApiTokens()
      .then(setTokens)
      .catch((e: unknown) =>
        setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e)),
      );
  }, []);

  useEffect(loadTokens, [loadTokens]);

  const createBackup = async () => {
    setBackupBusy(true);
    setError(null);
    try {
      setBackup(await api.createBackup());
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    } finally {
      setBackupBusy(false);
    }
  };

  const createToken = async () => {
    setError(null);
    try {
      const created = await api.createApiToken(scope);
      setRawToken(created.token);
      loadTokens();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    }
  };

  const revokeToken = async (id: string) => {
    setError(null);
    try {
      await api.revokeApiToken(id);
      loadTokens();
    } catch (e) {
      setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
    }
  };

  const scopeOptions: DefaultOptionType[] = [
    { value: 'read', label: t('ops.tokenRead') },
    { value: 'write', label: t('ops.tokenWrite') },
  ];

  return (
    <div className="panel">
      <PageHeader
        title={t('ops.title')}
        subtitle={t('page.subtitle.operations')}
      />
      {error && <p className="error">{error}</p>}

      <div className="split">
      <section>
        <h2>{t('ops.backupTitle')}</h2>
        <p className="muted">{t('ops.backupIntro')}</p>
        <Button onClick={createBackup} loading={backupBusy}>
          {t('ops.backupRun')}
        </Button>
        {backup && (
          <p className="ops-notice">
            {t('ops.backupOk', { path: backup.path, bytes: String(backup.bytes) })}
          </p>
        )}
      </section>

      <section>
        <h2>{t('ops.tokenTitle')}</h2>
        <p className="muted">{t('ops.tokenIntro')}</p>
        <div className="ops-token-create">
          <Select
            aria-label={t('ops.tokenScope')}
            value={scope}
            onChange={(v) => setScope(v)}
            options={scopeOptions}
          />
          <Button type="primary" onClick={createToken}>
            {t('ops.tokenCreate')}
          </Button>
        </div>
        {rawToken && (
          <div className="token-box">
            <p>{t('ops.tokenReveal')}</p>
            <code>{rawToken}</code>
          </div>
        )}
        <Table<ApiToken>
          rowKey="id"
          size="small"
          dataSource={tokens}
          pagination={false}
          locale={{ emptyText: t('ops.tokenNone') }}
          columns={[
            {
              title: t('ops.tokenScope'),
              dataIndex: 'scope',
              render: (v: string) => <Tag color={v === 'write' ? 'warning' : 'default'}>{v}</Tag>,
            },
            { title: t('ops.tokenCreated'), dataIndex: 'created_at', render: formatTime },
            { title: t('ops.tokenLastUsed'), dataIndex: 'last_used_at', render: formatTime },
            {
              title: '',
              key: 'actions',
              render: (_: unknown, row: ApiToken) => (
                <Popconfirm
                  title={t('ops.tokenRevoke')}
                  onConfirm={() => revokeToken(row.id)}
                >
                  <Button type="link" danger size="small">
                    {t('ops.tokenRevoke')}
                  </Button>
                </Popconfirm>
              ),
            },
          ]}
        />
        <p className="muted">{t('ops.restoreHint')}</p>
      </section>
      </div>
    </div>
  );
}
