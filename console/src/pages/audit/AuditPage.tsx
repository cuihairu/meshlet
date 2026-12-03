import { useCallback, useEffect, useState } from 'react';
import { Table, Tag } from 'antd';
import { api, ApiError, type AuditEvent } from '../../api';
import { PageHeader } from '../../components/PageHeader';
import { useLanguage } from '../../i18n/language-context';
import { formatTime } from '../../lib/format';

const PAGE_SIZE = 20;

/** /audit — read-only view of the server's controlled-field audit trail. */
export function AuditPage() {
  const { t } = useLanguage();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback((nextPage: number) => {
    setLoading(true);
    api
      .listAudit(PAGE_SIZE, (nextPage - 1) * PAGE_SIZE)
      .then((result) => {
        setEvents(result.events);
        setTotal(result.total);
        setError(null);
      })
      .catch((e: unknown) => {
        setError(e instanceof ApiError ? `${e.code}: ${e.message}` : String(e));
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => load(page), [page, load]);

  return (
    <div className="panel">
      <PageHeader
        title={t('audit.title')}
        subtitle={t('page.subtitle.audit')}
      />
      <section>
        <p className="muted">{t('audit.intro')}</p>
        {error && <p className="error">{t('audit.loadError', { msg: error })}</p>}
        <Table<AuditEvent>
          rowKey="id"
          size="small"
          loading={loading}
          dataSource={events}
          pagination={{
            current: page,
            pageSize: PAGE_SIZE,
            total,
            showSizeChanger: false,
            onChange: setPage,
          }}
          columns={[
            {
              title: t('audit.colTime'),
              dataIndex: 'created_at',
              render: (v: string) => formatTime(v),
            },
            {
              title: t('audit.colActor'),
              dataIndex: 'actor_id',
              render: (v: string) => <code>{v}</code>,
            },
            {
              title: t('audit.colAction'),
              dataIndex: 'action',
              render: (v: string) => <Tag>{v}</Tag>,
            },
            {
              title: t('audit.colTarget'),
              key: 'target',
              render: (_: unknown, row: AuditEvent) => (
                <span>
                  {row.target_type} <code>{row.target_id}</code>
                </span>
              ),
            },
            {
              title: t('audit.colDetail'),
              dataIndex: 'detail',
              render: (v: AuditEvent['detail']) =>
                v ? <code>{JSON.stringify(v)}</code> : '—',
            },
          ]}
          locale={{ emptyText: t('audit.none') }}
        />
      </section>
    </div>
  );
}
