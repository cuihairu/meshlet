> **English** | [中文](README.zh.md)

<p align="center"><img src="logo-copper.svg" width="64" height="64"></p>

<h1 align="center">meshlet</h1>

<p align="center"><a href="https://github.com/cuihairu/meshlet/releases"><img alt="Status" src="https://img.shields.io/badge/status-in%20development-orange"></a> <a href="https://github.com/cuihairu/meshlet/actions/workflows/ci.yml"><img src="https://github.com/cuihairu/meshlet/actions/workflows/ci.yml/badge.svg" alt="Tests"></a> <a href="https://github.com/cuihairu/meshlet/actions/workflows/docs.yml"><img src="https://github.com/cuihairu/meshlet/actions/workflows/docs.yml/badge.svg" alt="Docs deploy"></a> <a href="https://cuihairu.github.io/meshlet/"><img src="https://img.shields.io/badge/docs-site-brightgreen" alt="Docs"></a> <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License"></a></p>

Self-hosted private networking on your own VPS — Rust + WireGuard.

## What it is

Deploy the server on a VPS with a public IPv4 address, install agents on your Linux / Windows devices, and you get a private virtual network you fully control:

- Stable overlay IPv4 addresses between devices, relayed through your VPS
- Access to LANs behind a gateway device
- Alias prefixes for overlapping subnets (e.g. two `192.168.1.0/24`)
- A web console for networks, devices, routes, topology, diagnostics and audit
- Hub relay always available as fallback; same-LAN and hole-punched direct links upgrade the path (see [design notes](docs/design/linux-disconnect-and-join-codes-2026-12-03.md))

Not in scope for v1: public relay networks, L2 bridging, internet-exit VPN.

### Join a network

1. Create a network in the console and mint a **bootstrap token** (the first network uses UDP `51820`, later ones increment).
2. Install the agent with that token — the device shows up as **Pending**.
3. Approve the device and apply the network's current configuration revision.
4. The agent pulls the plan, reconciles it against kernel state, applies tunnel/routes, and reports a receipt; heartbeats then keep presence up to date.

The **agent token** issued at registration is used for plan pulls and heartbeats. **API tokens** are a separate credential for the management API. See the [installation guide](docs/guide/install.md) for details.

## Quick start

Nightly builds run daily at **19:17 UTC (03:17 Asia/Shanghai)** and publish a rolling [prerelease](https://github.com/cuihairu/meshlet/releases/tag/nightly) after checks and Linux kernel dataplane tests pass. Assets include Linux x86_64 / ARM64 static tarballs, split `deb` / `rpm` packages, OpenWrt `.ipk` packages, a Windows zip with `install.ps1`, and installers. The `nightly` tag is overwritten on every successful run; there are no dated releases yet.

**Server on a VPS:**

```bash
curl -fsSL https://github.com/cuihairu/meshlet/releases/download/nightly/install.sh | sudo bash -s -- server
```

The installer installs dependencies, verifies SHA-256, creates a service account and a local WireGuard key, and enables the service. The console binds `127.0.0.1:8080` by default — reach a remote VPS over SSH:

```bash
ssh -L 8080:127.0.0.1:8080 user@your-vps
```

Open `http://127.0.0.1:8080`, create the administrator, a network and a bootstrap token. Allow the network's UDP port in the VPS firewall. Put an HTTPS reverse proxy in front for public administration.

**Agent on a Linux device:**

```bash
curl -fsSL https://github.com/cuihairu/meshlet/releases/download/nightly/install.sh | sudo bash -s -- agent \
  --server-url 'https://meshlet.example.com' \
  --hub-endpoint 'YOUR_VPS_PUBLIC_IP:51820' \
  --bootstrap-token 'TOKEN_FROM_THE_CONSOLE' \
  --name 'home-linux'
```

Then approve the device in the console and apply the current revision. Re-run the same role command to upgrade — TOML files, private keys, device credentials and databases are preserved.

A fresh install records its release channel in `[upgrade]`: `nightly` (or another dev tag) follows the daily `dev` channel; any other tag follows `stable`. Automatic checks run hourly against the hub's `/api/v1/release-index` and compare the commit date embedded in each build, so two daily builds sharing one package version are still ordered; a stable node is never offered a dev build, and vice versa. Existing installs keep their config — to opt in, set `enabled = true`, `channel = "dev"` (or `"stable"`), and `index_url = "https://<hub>/api/v1/release-index"` in `agent.toml`. `meshlet update` shows the last check result. Use `--no-start` to install without starting.

```bash
systemctl status meshlet-server   # use meshlet-agent on a device
journalctl -u meshlet-server -n 100 --no-pager
cat /usr/local/share/meshlet/server-build-info
```

## Other install options

**Linux packages (deb / rpm)** — the nightly publishes component-split packages for both architectures: `meshlet-server` (binary, systemd unit, console, example config), `meshlet-agent` (binary, unit, config) and `meshlet-cli`. Packages create the service account and state directory but deliberately do not generate live configuration; copy `/etc/meshlet/*.toml.example`, fill it in, generate the key (`wg genkey > /etc/meshlet/hub.key` for the server), then `sudo systemctl enable --now meshlet-server` (or `meshlet-agent`). For a guided first install use `install.sh` above.

```bash
# Debian / Ubuntu (replace amd64 with arm64 on ARM)
curl -fLO https://github.com/cuihairu/meshlet/releases/download/nightly/meshlet-server_0.0.0.nightly_amd64.deb
curl -fLO https://github.com/cuihairu/meshlet/releases/download/nightly/meshlet-agent_0.0.0.nightly_amd64.deb
sudo apt install ./meshlet-server_0.0.0.nightly_amd64.deb ./meshlet-agent_0.0.0.nightly_amd64.deb

# Fedora / RHEL (replace x86_64 with aarch64 on ARM)
sudo dnf install https://github.com/cuihairu/meshlet/releases/download/nightly/meshlet-server-0.0.0.nightly-1.x86_64.rpm
sudo dnf install https://github.com/cuihairu/meshlet/releases/download/nightly/meshlet-agent-0.0.0.nightly-1.x86_64.rpm
```

**OpenWrt / iStoreOS (opkg)** — three `.ipk` files per architecture: the static-musl package with procd init + UCI config, a LuCI app, and an iStore metadata package that pulls the others. UCI (`/etc/config/meshlet`) is the single source of truth; both server and agent roles default to disabled. The hub needs `kmod-wireguard` and a `wg` tool (iStoreOS ships it).

```bash
opkg install meshlet-nightly-openwrt-x86_64.ipk        # or -aarch64
opkg install meshlet-nightly-openwrt-luci-app.ipk
opkg install meshlet-nightly-openwrt-app-meta.ipk      # optional; pulls the rest
```

LuCI lives under **Services → Meshlet 组网**. It is an operations surface (service state, online device counts, log excerpt); device approval, revisions and topology remain in the server's web console. Note the default `127.0.0.1:8080` bind is loopback-only — use a LAN-facing bind or a reverse proxy.

**Windows** — the nightly publishes a Windows agent+CLI+tray-app zip (`meshlet-nightly-windows-x86_64.zip`), an MSI and `install.ps1`. Install from PowerShell (no elevation needed; the agent runs in the user session):

```powershell
Invoke-RestMethod https://github.com/cuihairu/meshlet/releases/download/nightly/install.ps1 -OutFile install.ps1
pwsh -File .\install.ps1 -ServerUrl 'https://meshlet.example.com' -HubEndpoint '203.0.113.10:51820' -BootstrapToken 'TOKEN_FROM_THE_CONSOLE' -DeviceName 'home-windows'
```

The installer verifies SHA-256, installs `meshlet-agent.exe`, `meshlet-cli.exe` and the Tauri tray app `meshlet-tray.exe` into `%LOCALAPPDATA%\meshlet` (plus the WireGuardNT runtime `wireguard.dll`), adds that directory to the user PATH, and registers per-user logon autostart. The CLI is also copied as `meshlet.exe`, so the documented `meshlet info` / `meshlet peers` commands work directly from PowerShell. Re-run to upgrade; `agent.toml` and credentials are preserved. `-NoStartTray` skips an immediate tray launch without removing its autostart entry. Data-plane apply on Windows is wired per ADR-008 (tunnel-only v1).

**Direct links on a shared underlay** — direct connect is an upgrade on top of hub relay and is on by default, but it needs a reachable face:

- Same L2 segment: opt in to LAN neighbour discovery on every node, with a shared PSK so beacons are HMAC-authenticated:
  ```toml
  [dataplane.direct_connect]
  enabled = true
  lan_discovery = true
  lan_discovery_psk = "same secret on every node of this L2 segment"
  ```
- Different L2 segments sharing a third-party underlay (e.g. both nodes joined to a ZeroTier network `10.147.19.0/24`): LAN broadcasts never cross segments, so both ends must explicitly trust the CIDR:
  ```toml
  [dataplane.direct_connect]
  enabled = true
  trusted_underlays = ["10.147.19.0/24"]
  ```

Restart both agents after changing the config. Without a usable face the agents only advertise public candidates, which cannot hairpin across NAT — peers cycle through `direct_pending` and fall back to hub relay, and RTT / last-handshake stay empty because they are direct-link readings. The hub drops public candidates when both ends share one public IP (same-NAT suppression).

To build from source, use a native Windows Rust toolchain (Linux cross-builds are check/clippy only), then run the agent from an elevated terminal:

```powershell
git clone https://github.com/cuihairu/meshlet.git
cd meshlet
cargo build --release --bin meshlet-agent
meshlet-agent.exe C:\ProgramData\meshlet\agent.toml
```

See the [installation guide](docs/guide/install.md) for config keys and [Windows acceptance evidence](docs/acceptance-evidence/) for real-machine results.

## Components

| Component | Role |
| --- | --- |
| `apps/server` | Control plane + web console (networks, devices, routes, diagnostics, audit, backup) |
| `apps/agent` | Device agent: pull plan → reconcile → apply tunnel/routes → heartbeat; also serves the local IPC socket |
| `apps/tray-app` | Tauri tray + local panel; reads agent state over the local IPC socket with a file fallback |
| `apps/cli` | Standalone command-line client |
| `crates/meshlet-network` | Linux / Windows dataplane backends and preflight checks |
| `crates/meshlet-local-ipc` | Local agent ↔ tray transport |

## Documentation

| Document | Contents |
| --- | --- |
| [Installation guide](docs/guide/install.md) | Configuration, reverse proxy, upgrades, troubleshooting |
| [Console function inventory](docs/design/console-function-inventory-2026-12-03.md) | Console pages, dashboard redesign and pixel-parity notes |
| [Linux disconnect & join codes](docs/design/linux-disconnect-and-join-codes-2026-12-03.md) | Disconnect root cause, join-credential design, three-machine test record |
| [Local panel redesign](docs/design/local-panel-redesign-2026-12-03.md) | Tray panel design and socket transport |
| [Architecture overview](docs/analysis/architecture.md) | Modules and data flow |
| [Architecture and TODO review](docs/analysis/architecture-review-2026-10-17.md) | Verified gaps and proposed priorities |
| [Personal networking comparison](docs/analysis/personal-networking-comparison.md) | 61 capabilities vs ZeroTier and Tailscale, with sources |
| [Acceptance evidence](docs/acceptance-evidence/) | Real-machine and netns test records |
| [TODO](todo.md) | Tracked items with phase and acceptance criteria |

Full documentation site: <https://cuihairu.github.io/meshlet/> · [logo preview](https://cuihairu.github.io/meshlet/design/logo-preview.html)

## Status

The control plane and WireGuard dataplane are implemented: networks, invites, device enrollment, LAN routes, Alias mappings, diagnostics, backup/restore, session auth, CSRF, API tokens, audit and presence. The config-revision state machine never claims a DB write is effective before it is applied. The agent path is covered by the workspace test suite, including privileged netns tests driving a real kernel WireGuard and real iptables.

Real-machine acceptance has passed for the Windows tunnel lifecycle, installer and end-to-end apply walkthrough (2026-11-12/13); the current Tauri tray app replaced the retired read-only `tray-host` and still needs its own acceptance. Long-run soak and empty-VPS walkthroughs remain open. See [TODO](todo.md) and [acceptance evidence](docs/acceptance-evidence/) for the current checklist — local tests do not substitute for deployment acceptance.

### Local testing convention

CI and local development gate on the changed surface area; a docs-only edit should not trigger a full build.

1. **Docs-only changes** (`*.md`, `docs/**`, images): no compile — the main CI workflow's `paths-ignore` already skips them.
2. **Code changes**: run only the affected subset, e.g. `cargo test -p <changed crate>`.
3. **Full suite** (`cargo test --workspace`): only for Cargo.toml / Cargo.lock / console lockfile changes, `.github/**`, Docker/Compose config, and pre-release.

## License

[Apache-2.0](LICENSE)

---

[中文版本](README.zh.md)
