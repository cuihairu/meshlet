import { useEffect, useState, type ReactNode } from 'react';
import { Button, ConfigProvider, Form, Input, Select } from 'antd';
import {
  ApartmentOutlined,
  DashboardOutlined,
  DesktopOutlined,
  ExperimentOutlined,
  FileSearchOutlined,
  RocketOutlined,
  SwapOutlined,
  TeamOutlined,
  ToolOutlined,
  ClusterOutlined,
} from '@ant-design/icons';
import enUS from 'antd/locale/en_US';
import zhCN from 'antd/locale/zh_CN';
import {
  HashRouter,
  Link,
  Navigate,
  NavLink,
  Route,
  Routes,
} from 'react-router-dom';
import { api, ApiError, type SessionUser } from './api';
import { useNetwork } from './network-context';
import { NetworkProvider } from './network-provider';
import { useLanguage, type Translate } from './i18n/language-context';
import type { MessageKey } from './i18n/en';
import { LanguageSwitch } from './i18n/LanguageSwitch';
import { useTheme } from './theme/theme-context';
import { antdThemeConfig } from './theme/antd-theme';
import { ThemeSwitch } from './theme/ThemeSwitch';
import { AccessPage } from './pages/access/AccessPage';
import { DevicesPage } from './pages/devices/DevicesPage';
import { ForwardsPage } from './pages/forwards/ForwardsPage';
import { DiagnosticsPage } from './pages/diagnostics/DiagnosticsPage';
import { TopologyPage } from './pages/topology/TopologyPage';
import { NetworksPage } from './pages/networks/NetworksPage';
import { DashboardPage } from './pages/dashboard/DashboardPage';
import { PublishPage } from './pages/publish/PublishPage';
import { AuditPage } from './pages/audit/AuditPage';
import { OperationsPage } from './pages/operations/OperationsPage';
import './theme.css';
import './App.css';
import './preview-parity.css';

/**
 * Brand mark — the meshlet hex relay: the original hexagonal shell keeps the
 * tray identity, while three links converge on a central node. Shared with
 * the tray panel and the favicon so all surfaces show the same mark.
 */
function BrandMark({ size = 26 }: { size?: number }) {
  return (
    <svg
      className="brand-mark"
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M16 3 L27 9.5 V22.5 L16 29 L5 22.5 V9.5 Z"
        stroke="#C97B2E"
        strokeWidth="2.6"
        strokeLinejoin="round"
      />
      <path
        d="M16 16 L16 8 M16 16 L9 20 M16 16 L23 20"
        stroke="#C97B2E"
        strokeWidth="1.6"
        strokeLinecap="round"
        opacity="0.85"
      />
      <circle cx="16" cy="16" r="3" fill="#0F6E56" />
    </svg>
  );
}

interface NavItemDef {
  to: string;
  labelKey: MessageKey;
  icon: ReactNode;
}

interface NavGroupDef {
  labelKey: MessageKey;
  items: NavItemDef[];
}

/**
 * Information architecture, grouped by user intent rather than by backend
 * object: monitor first, then devices/access, then network configuration,
 * then operations. Every route has one canonical home.
 */
const NAV_GROUPS: NavGroupDef[] = [
  {
    labelKey: 'nav.group.overview',
    items: [{ to: '/dashboard', labelKey: 'nav.dashboard', icon: <DashboardOutlined /> }],
  },
  {
    labelKey: 'nav.group.monitor',
    items: [
      { to: '/topology', labelKey: 'nav.topology', icon: <ApartmentOutlined /> },
      { to: '/diagnostics', labelKey: 'nav.diagnostics', icon: <ExperimentOutlined /> },
    ],
  },
  {
    labelKey: 'nav.group.devices',
    items: [
      { to: '/devices', labelKey: 'nav.devices', icon: <DesktopOutlined /> },
      { to: '/access', labelKey: 'nav.access', icon: <TeamOutlined /> },
    ],
  },
  {
    labelKey: 'nav.group.network',
    items: [
      { to: '/networks', labelKey: 'nav.networks', icon: <ClusterOutlined /> },
      { to: '/forwards', labelKey: 'nav.forwards', icon: <SwapOutlined /> },
      { to: '/publish', labelKey: 'nav.publish', icon: <RocketOutlined /> },
    ],
  },
  {
    labelKey: 'nav.group.operations',
    items: [
      { to: '/audit', labelKey: 'nav.audit', icon: <FileSearchOutlined /> },
      { to: '/operations', labelKey: 'nav.operations', icon: <ToolOutlined /> },
    ],
  },
];

function ConsoleNav({ t }: { t: Translate }) {
  return (
    <nav className="sidenav" aria-label={t('shell.consoleDomains')}>
      {NAV_GROUPS.map((group) => (
        <div className="nav-group" key={group.labelKey}>
          <span className="nav-group-label">{t(group.labelKey)}</span>
          {group.items.map((item) => (
            <NavLink key={item.to} to={item.to}>
              <span className="nav-icon" aria-hidden="true">
                {item.icon}
              </span>
              <span>{t(item.labelKey)}</span>
            </NavLink>
          ))}
        </div>
      ))}
    </nav>
  );
}

function NotFound() {
  const { t } = useLanguage();
  return (
    <div className="not-found">
      <h1>{t('shell.notFound')}</h1>
      <p className="muted">{t('shell.notFoundHint')}</p>
      <Link to="/dashboard">{t('shell.backToDashboard')}</Link>
    </div>
  );
}

type AuthState =
  | { kind: 'checking' }
  | { kind: 'signed-out' }
  | { kind: 'signed-in'; user: SessionUser };

function App() {
  const [auth, setAuth] = useState<AuthState>({ kind: 'checking' });
  const { lang, t } = useLanguage();
  const { theme } = useTheme();

  useEffect(() => {
    api
      .me()
      .then((user) => setAuth({ kind: 'signed-in', user }))
      .catch(() => setAuth({ kind: 'signed-out' }));
  }, []);

  const onSignedIn = (user: SessionUser) => {
    setAuth({ kind: 'signed-in', user });
  };

  const onLogout = async () => {
    try {
      await api.logout();
    } catch {
      // Even a failed logout drops the session locally.
    }
    setAuth({ kind: 'signed-out' });
  };

  return (
    <ConfigProvider
      locale={lang === 'zh' ? zhCN : enUS}
      theme={antdThemeConfig(theme)}
    >
      <HashRouter>
        <div className="app">
          {auth.kind === 'signed-in' && (
            <NetworkProvider>
              <ConsoleLayout user={auth.user} onLogout={onLogout} />
            </NetworkProvider>
          )}
          <main>
            {auth.kind === 'checking' && <p className="muted">{t('app.loading')}</p>}
            {auth.kind === 'signed-out' && <AuthGate onSignedIn={onSignedIn} />}
          </main>
        </div>
      </HashRouter>
    </ConfigProvider>
  );
}

/** Signed-in shell: top bar, grouped navigation and one page per intent. */
function ConsoleLayout({
  user,
  onLogout,
}: {
  user: SessionUser;
  onLogout: () => void;
}) {
  const { t } = useLanguage();
  return (
    <>
      <header className="topbar">
        <Link to="/dashboard" className="brand" aria-label="meshlet overview">
          <BrandMark />
          <span>meshlet</span>
        </Link>
        <NetworkSelector />
        <span className="user">
          <LanguageSwitch />
          <ThemeSwitch />
          {user.email}
          <Button type="text" onClick={onLogout}>
            {t('shell.signOut')}
          </Button>
        </span>
      </header>
      <main className="shell">
        <ConsoleNav t={t} />
        <div className="page">
          <Routes>
            <Route path="/" element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/networks" element={<NetworksPage />} />
            <Route path="/access" element={<AccessPage />} />
            <Route path="/devices" element={<DevicesPage />} />
            <Route path="/forwards" element={<ForwardsPage />} />
            <Route path="/publish" element={<PublishPage />} />
            <Route path="/topology" element={<TopologyPage />} />
            <Route path="/diagnostics" element={<DiagnosticsPage />} />
            <Route path="/audit" element={<AuditPage />} />
            <Route path="/operations" element={<OperationsPage />} />
            <Route path="*" element={<NotFound />} />
          </Routes>
        </div>
      </main>
    </>
  );
}

/** Top-bar network picker — the selection is shared by every domain page. */
function NetworkSelector() {
  const { networks, loading, selectedId, select } = useNetwork();
  const { t } = useLanguage();
  return (
    <Select
      className="network-picker"
      aria-label="network"
      value={selectedId ?? undefined}
      onChange={(value) => select(value ?? null)}
      loading={loading}
      disabled={!loading && networks.length === 0}
      placeholder={
        loading ? t('shell.networkLoading') : t('shell.networkPlaceholder')
      }
      options={networks.map((n) => ({
        value: n.id,
        label: `${n.name} (${n.overlay_cidr})`,
      }))}
    />
  );
}

function AuthGate({ onSignedIn }: { onSignedIn: (user: SessionUser) => void }) {
  const [mode, setMode] = useState<'login' | 'bootstrap'>('login');
  const [step, setStep] = useState<'credentials' | 'code'>('credentials');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { t } = useLanguage();

  const submit = async (values: { email: string; password: string; code?: string }) => {
    setBusy(true);
    setError(null);
    try {
      if (step === 'code') {
        // Second step: resubmit the login with the TOTP code.
        const user = await api.login(values.email, values.password, values.code);
        onSignedIn(user);
      } else {
        const user =
          mode === 'login'
            ? await api.login(values.email, values.password)
            : await api.bootstrap(values.email, values.password);
        if (mode === 'login' && user.two_factor_required) {
          // Server demands the TOTP second step (no session established) — enter the verification-code step.
          setStep('code');
          return;
        }
        onSignedIn(user);
      }
    } catch (e) {
      if (e instanceof ApiError) {
        // Wrong code at the second step: the server returns 401 (the auth.rs bad_totp_code path),
        // not two_factor_required. This must be surfaced explicitly as "verification code invalid",
        // and must not be misread as "code missing, request again" and linger on the code step with no hint.
        if (step === 'code' && e.status === 401) {
          setError(t('auth.verifyCodeInvalid'));
          return;
        }
        setError(`${e.code}: ${e.message}`);
        // Bootstrap closes once an admin exists — send the user to login.
        if (mode === 'bootstrap' && e.code === 'conflict') setMode('login');
      } else {
        setError(String(e));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-wrap">
      <span className="brand auth-brand" aria-hidden="true">
        <BrandMark size={34} />
        <span>meshlet</span>
      </span>
      <Form className="auth" layout="vertical" onFinish={submit}>
        <h1>
          {step === 'code'
            ? t('auth.verifyCode')
            : mode === 'login'
              ? t('auth.signIn')
              : t('auth.createFirstAdmin')}
        </h1>
      {step === 'code' && <p className="muted">{t('auth.codeHint')}</p>}
      {mode === 'bootstrap' && step === 'credentials' && (
        <p className="muted">{t('auth.noAdminHint')}</p>
      )}
      <Form.Item
        label={t('auth.email')}
        name="email"
        rules={[{ required: true, message: t('auth.required') }]}
      >
        <Input type="email" autoComplete="username" disabled={step === 'code'} />
      </Form.Item>
      <Form.Item
        label={t('auth.password')}
        name="password"
        rules={[
          { required: true, message: t('auth.required') },
          ...(mode === 'bootstrap'
            ? [{ min: 12, message: t('auth.passwordMin') }]
            : []),
        ]}
      >
        <Input.Password
          autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
          disabled={step === 'code'}
        />
      </Form.Item>
      {step === 'code' && (
        <Form.Item
          label={t('auth.code')}
          name="code"
          rules={[{ required: true, message: t('auth.required') }]}
        >
          <Input inputMode="numeric" autoComplete="one-time-code" maxLength={6} />
        </Form.Item>
      )}
      {error && <p className="error">{error}</p>}
      <Button type="primary" htmlType="submit" loading={busy} block>
        {step === 'code'
          ? t('auth.verify')
          : mode === 'login'
            ? t('auth.signIn')
            : t('auth.createAdmin')}
      </Button>
      <Button
        type="link"
        block
        onClick={() => {
          if (step === 'code') {
            // Back to the credentials step (keeping the current login mode).
            setStep('credentials');
          } else {
            setMode(mode === 'login' ? 'bootstrap' : 'login');
          }
          setError(null);
        }}
      >
        {step === 'code'
          ? t('auth.backToSignIn')
          : mode === 'login'
            ? t('auth.firstRun')
            : t('auth.backToSignIn')}
      </Button>
      </Form>
    </div>
  );
}


export default App;
