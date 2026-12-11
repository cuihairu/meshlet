import { cleanup, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as api from './api';
import { DirectPeersBlock } from './pages/diagnostics/DirectPeersBlock';
import { NetCheckAggregateBlock } from './pages/diagnostics/NetCheckAggregateBlock';
import { NetworkSnapshotBlock } from './pages/diagnostics/NetworkSnapshotBlock';

const device = (over: Partial<api.Device>): api.Device => ({
  id: 'dev-edge',
  network_id: 'net-1',
  name: 'edge',
  virtual_ipv4: '10.240.0.2',
  public_key: 'pk-edge',
  fingerprint: 'fp-edge',
  status: 'active',
  created_at: '2026-01-01T00:00:00Z',
  last_seen_at: null,
  online_state: 'online',
  presence_source: 'agent_report',
  dataplane_evidence: null,
  approved_at: '2026-01-01T00:00:00Z',
  direct_links: [],
  diagnostics: null,
  observed_endpoint: null,
  public_endpoint: null,
  ...over,
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('DirectPeersBlock', () => {
  it('renders direct links as rows with mode/endpoint/RTT/traffic', async () => {
    vi.spyOn(api.api, 'listDevices').mockResolvedValue([
      device({
        direct_links: [
          {
            public_key: 'pk-hub',
            virtual_ipv4: '10.240.0.1',
            link_state: 'direct',
            last_handshake_age_secs: 12,
            peer_name: 'hub-node',
            connection_mode: 'p2p_direct',
            endpoint: '192.168.1.50:51821',
            rtt_ms: 3,
            rx_bytes: 2048,
            tx_bytes: 111,
          },
        ],
      }),
    ]);
    render(<DirectPeersBlock networkId="net-1" />);

    // Column headers and all fields are visible (raw values untranslated, UI labels default to en).
    expect(await screen.findByText('edge')).toBeTruthy();
    expect(screen.getByText('hub-node')).toBeTruthy();
    expect(screen.getByText('P2P')).toBeTruthy();
    expect(screen.getByText('192.168.1.50:51821')).toBeTruthy();
    expect(screen.getByText('3 ms')).toBeTruthy();
    expect(screen.getByText(/2\.0K↑ 111B↓/)).toBeTruthy();
    expect(screen.getByText(/12s ago/)).toBeTruthy();
  });

  it('shows the empty hint when no device reports a direct link', async () => {
    vi.spyOn(api.api, 'listDevices').mockResolvedValue([device({ direct_links: [] })]);
    render(<DirectPeersBlock networkId="net-1" />);
    expect(await screen.findByText(/no device reported a direct link/)).toBeTruthy();
  });

  it('renders all candidates with endpoint/RTT/loss/current selection (SEL-004)', async () => {
    // Simulate two candidates: c1 selected (current), c2 backup.
    vi.spyOn(api.api, 'listDevices').mockResolvedValue([
      device({
        direct_links: [
          {
            public_key: 'pk-hub',
            virtual_ipv4: '10.240.0.1',
            link_state: 'direct',
            last_handshake_age_secs: 5,
            peer_name: 'hub-node',
            connection_mode: 'p2p_direct',
            endpoint: '192.168.1.50:51821',
            rtt_ms: 11,
            rx_bytes: 0,
            tx_bytes: 0,
            candidates: [
              {
                endpoint: '192.168.1.50:51821',
                kind: 'lan',
                rtt_ms: 11,
                loss_rate: 0,
                selected: true,
                reason: 'current',
              },
              {
                endpoint: '192.168.1.60:51821',
                kind: 'lan',
                rtt_ms: 40,
                loss_rate: 0.5,
                selected: false,
                reason: 'backup',
              },
            ],
          },
        ],
      }),
    ]);
    render(<DirectPeersBlock networkId="net-1" />);

    expect(await screen.findByText('hub-node')).toBeTruthy();
    const candidateTable = screen.getByText('candidates').closest('.direct-candidates')! as HTMLElement;
    const candidateScope = within(candidateTable);
    // All candidates visible (endpoint/RTT/loss/selected flag and reason).
    expect(candidateScope.getByText('192.168.1.50:51821')).toBeTruthy();
    expect(candidateScope.getByText('192.168.1.60:51821')).toBeTruthy();
    expect(candidateScope.getByText('11 ms')).toBeTruthy();
    expect(candidateScope.getByText('40 ms')).toBeTruthy();
    expect(candidateScope.getByText('50%')).toBeTruthy(); // loss rate 0.5 → 50%
    expect(candidateScope.getByText('current')).toBeTruthy();
    expect(candidateScope.getByText('backup')).toBeTruthy();
    expect(candidateScope.getByText('selected')).toBeTruthy(); // selected marker
  });
});

describe('NetworkSnapshotBlock', () => {
  const snap = {
    collected_at: '2026-11-01T04:00:00Z',
    route_table: ['default via 10.0.0.1 dev eth0', '10.240.0.0/16 dev wg-mlt proto kernel'],
    interfaces: [
      { name: 'wg-mlt', ipv4: '10.240.0.4', prefix: 24, state: 'up', mtu: 1420 },
      { name: 'eth0', ipv4: '', prefix: null, state: 'up', mtu: 1500 },
    ],
    wg: [
      {
        public_key: 'pk-hub',
        endpoint: '106.14.216.177:51820',
        allowed_ips: '10.240.0.0/16',
        last_handshake: 1_730_000_000,
        rx_bytes: 4096,
        tx_bytes: 128,
      },
    ],
    netcheck: null,
  };

  it('renders routes, interfaces and wg readings for a device that reported', async () => {
    vi.spyOn(api.api, 'listDevices').mockResolvedValue([device({ diagnostics: snap })]);
    render(<NetworkSnapshotBlock networkId="net-1" />);

    expect(await screen.findByText('edge')).toBeTruthy();
    // route table raw lines (whole <pre> is one text node → substring match)
    expect(screen.getByText(/default via 10\.0\.0\.1 dev eth0/)).toBeTruthy();
    // interface row
    expect(screen.getByText('wg-mlt')).toBeTruthy();
    expect(screen.getByText('10.240.0.4/24')).toBeTruthy();
    // wg row
    expect(screen.getByText('106.14.216.177:51820')).toBeTruthy();
    expect(screen.getByText('10.240.0.0/16')).toBeTruthy();
    expect(screen.getByText(/4\.0K↑ 128B↓/)).toBeTruthy();
    // absolute handshake time (same locale call the component makes)
    expect(
      screen.getByText(new Date(1_730_000_000 * 1000).toLocaleString()),
    ).toBeTruthy();
  });

  it('shows the empty hint when no device reported a snapshot', async () => {
    vi.spyOn(api.api, 'listDevices').mockResolvedValue([device({ diagnostics: null })]);
    render(<NetworkSnapshotBlock networkId="net-1" />);
    expect(await screen.findByText(/no device reported a network snapshot/)).toBeTruthy();
  });

  it('renders hub-observed endpoints under the device head (P2P-⑤)', async () => {
    vi.spyOn(api.api, 'listDevices').mockResolvedValue([
      device({
        diagnostics: snap,
        observed_endpoint: '203.0.113.7:51820',
        public_endpoint: '203.0.113.7:51820',
      }),
    ]);
    render(<NetworkSnapshotBlock networkId="net-1" />);

    expect(await screen.findByText(/observed 203\.0\.113\.7:51820/)).toBeTruthy();
    expect(screen.getByText(/public 203\.0\.113\.7:51820/)).toBeTruthy();
  });
});

describe('NetCheckAggregateBlock', () => {
  it('renders the layered fault statistics from the aggregate endpoint', async () => {
    vi.spyOn(api.api, 'getNetcheckAggregate').mockResolvedValue({
      total_runs: 3,
      overall_counts: { degraded: 2, healthy: 1 },
      findings: [
        { id: 'weak-wifi', title: 'weak wifi', severity: 'warn', unhealthy_runs: 2, healthy_runs: 0, devices: 1 },
      ],
      devices: [
        { device_id: 'dev-1', name: 'node-a', registered: true, latest_score: 100, latest_overall: 'healthy', avg_score: 72, runs: 3, last_reported_at: '2026-12-02T00:00:00Z' },
      ],
      timeline: [{ day: '2026-12-01', avg_score: 57.5, min_score: 55, runs: 2 }],
    });
    render(<NetCheckAggregateBlock networkId="net-1" />);

    // overall distribution + the ranked finding + device + timeline day.
    expect(await screen.findByText(/node-a/)).toBeTruthy();
    expect(screen.getByText(/weak wifi/)).toBeTruthy();
    expect(screen.getByText('2026-12-01')).toBeTruthy();
  });

  it('labels a deleted device instead of showing it as a live member', async () => {
    vi.spyOn(api.api, 'getNetcheckAggregate').mockResolvedValue({
      total_runs: 1,
      overall_counts: { degraded: 1 },
      findings: [],
      devices: [
        // No registry row remains (no FK on the ledger): history survives,
        // but the row must be tagged as removed, not rendered as live.
        { device_id: 'dev-gone', name: '', registered: false, latest_score: 60, latest_overall: 'degraded', avg_score: 60, runs: 1, last_reported_at: '2026-12-01T00:03:00Z' },
      ],
      timeline: [],
    });
    render(<NetCheckAggregateBlock networkId="net-1" />);

    expect(await screen.findByText(/dev-gone/)).toBeTruthy();
    expect(screen.getByText(/removed|已删除/)).toBeTruthy();
  });

  it('shows the live verdict when there are no journal runs yet', async () => {
    vi.spyOn(api.api, 'getNetcheckAggregate').mockResolvedValue({
      total_runs: 0,
      overall_counts: {},
      findings: [],
      devices: [
        { device_id: 'dev-1', name: 'node-a', registered: true, latest_score: 100, latest_overall: 'healthy', avg_score: 0, runs: 0, last_reported_at: '2026-12-02T00:00:00Z' },
      ],
      timeline: [],
    });
    render(<NetCheckAggregateBlock networkId="net-1" />);
    expect(await screen.findByText('node-a')).toBeTruthy();
    expect(screen.getByText('100')).toBeTruthy();
    expect(screen.getByText('—')).toBeTruthy();
  });

  it('shows the empty hint when no device has reported a verdict', async () => {
    vi.spyOn(api.api, 'getNetcheckAggregate').mockResolvedValue({
      total_runs: 0,
      overall_counts: {},
      findings: [],
      devices: [],
      timeline: [],
    });
    render(<NetCheckAggregateBlock networkId="net-1" />);
    expect(await screen.findByText(/has reported a netcheck verdict yet|上报网络体检结论/)).toBeTruthy();
  });
});
