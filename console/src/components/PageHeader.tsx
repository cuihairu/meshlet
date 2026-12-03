import type { ReactNode } from 'react';

/**
 * Routed-page header matching the design preview: title, subtitle with an
 * optional network CIDR rendered as inline code, and right-aligned actions.
 * The h1 text is unchanged, so tests and i18n lookups stay intact.
 */
export function PageHeader({
  title,
  subtitle,
  code,
  actions,
}: {
  title: string;
  subtitle?: string;
  code?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="page-head">
      <div className="page-head-text">
        <h1>{title}</h1>
        {subtitle && (
          <p className="muted">
            {subtitle}
            {code && (
              <>
                {' · '}
                <code>{code}</code>
              </>
            )}
          </p>
        )}
      </div>
      {actions && <div className="page-head-actions">{actions}</div>}
    </div>
  );
}
