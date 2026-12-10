# Configuration State, Identity, and Security

## Revision lifecycle

Every change that affects desired network behavior creates a numbered revision. Revisions move through pending,
 applying, applied, failed, and rollback states. A database write is not proof of application;
 device acknowledgements and backend results provide separate evidence.

## Identity and credentials

Console users authenticate with sessions protected by CSRF checks on writes.
 External automation can use scoped API tokens. Agents use their own credentials.
 Invitations and bootstrap tokens are stored as digests, and device private keys remain on the device.

## Security boundaries

Pending registrations do not enter the active device registry or receive network plans.
 Operators approve them before address allocation and configuration inclusion.
 Audit events record management actions without exposing raw credentials.

## Verification

Tests cover validation, credential boundaries, revision transitions, and recovery.
 Privileged Linux networking and real-host behavior require the corresponding network-namespace or deployment evidence;
 unit tests alone do not establish them.

## SSH alias distribution

The hub can distribute SSH host aliases for every active device in a network, so operators can reach peers as `ssh <alias>` through the overlay.

- Hub side: the `[ssh_config]` TOML section is the explicit enable switch. Its absence means the hub does not distribute aliases at all.
  Per-device overrides live under `[ssh_config.overrides.<device-name>]` with optional `alias`, `user`, and `port` keys.
- Agent side: `[ssh_config_sync]` defaults to off. Enabling it (`enabled = true`) writes only the meshlet-owned fragment `~/.meshlet/ssh_config` atomically with mode `0600`.
  The optional `manage_include = true` prepends a single `Include ~/.meshlet/ssh_config` line at the top of `~/.ssh/config` (OpenSSH applies first-match, so a trailing include after `Host *` would never take effect), backing up the user's file once before the first modification.
  By default the agent only touches the home of the account it runs as. On root-run agents, `target_homes = ["/home/cui"]` opts into additional home directories: each target home gets its own fragment (`0600`, owner pinned to that home's user) and its own include management, one home failing never blocks the others. The state file `ssh-sync.json` lists every home under `homes` while keeping the legacy single-home top-level fields for old readers.
- Alias resolution is three-tier and honestly labeled: hub override (`hub-config`) > the device's reported hostname (`hostname`) > meshlet peer name (`peer-name`).
- **Address selection prefers a same-subnet LAN address.** A peer's overlay VIP always works, but it goes through the tunnel — hub relay, or a direct link that must be established first. When both machines report RFC1918 addresses on a shared /24, the alias points at the peer's LAN address instead and skips the tunnel entirely. Each host records why (`address_source`: `lan` / `overlay`), because a wrong address is otherwise indistinguishable from a correct one that is merely slow.
  - The comparison uses what each device reports in its heartbeat (`DirectEndpointReport::lan_addrs`), not a guess from its name.
  - A device's **own** alias always stays on the overlay: a LAN address is unreachable from any other network, so `ssh <self-alias>` from elsewhere would fail silently.
  - Multiple same-subnet candidates are sorted, so the plan hash does not flip between reconciles.
  - The peer must be re-planned for the change to take effect; a peer whose LAN report is empty (older agent, or no heartbeat yet) keeps the overlay.
- Absent plans (hub off or an older server) do not serialize the `ssh_config` field, so the existing `desired_config_hash` stays byte-identical and upgrades never trigger a full replay.

### Why the fragment lives at `~/.meshlet/ssh_config`

The generated file sits in a meshlet-owned directory under the user's home, not in
`~/.ssh/` and not in `~/.config/`. Three properties decide the location:

1. **It is agent-owned, not user-edited.** The whole file is re-rendered from the
   desired host table every reconcile round; a hand edit is lost on the next round
   by design, and the file says so in its header. `~/.config/` is the XDG location
   for *user* configuration, so putting a machine-generated file there would
   advertise an editability it does not have. For the same reason `~/.ssh/` is
   wrong: everything in that directory is either the user's own or a key the user
   guards, and a tool that inspects `~/.ssh` should never have to decide which
   entries it may rewrite.

2. **The user's `~/.ssh/config` is never rewritten.** The agent only ever adds one
   `Include` line at the top. Keeping the generated blocks in a separate file is
   what makes that possible — no parse-and-reserialize of a file the user owns, so
   comments, ordering and unrelated directives cannot be damaged.

3. **One spelling works on every platform.** OpenSSH expands `~` to the current
   user's home on Linux, macOS and Windows alike, so `Include ~/.meshlet/ssh_config`
   is a single literal that needs no quoting and no per-platform branch. Naming a
   Windows path under `%LOCALAPPDATA%` instead would reintroduce quoting problems
   for homes containing spaces (`C:\Users\First Last`).

The cost is that `~/.meshlet/` is not an XDG-defined location. That is accepted
deliberately: the file is application-private state, which XDG places under
`$XDG_STATE_HOME` (`~/.local/state`) rather than `~/.config`, and a single
`~/.meshlet/` directory is simpler to document and reason about than a path that
depends on an environment variable. If the fragment ever becomes user-editable,
the correct move is `~/.config/meshlet/ssh_config` — that would be a change of
ownership, not a change of convenience.

The Include line and the fragment path are two halves of one contract, so a test
(`fragment_path_and_include_line_agree`) pins them together: if only one side
moves, the Include points at a file nothing writes and `ssh <alias>` stops
resolving with no error anywhere.

### Running as a service: `target_homes` is required

The recommended host layout runs the agent as a service (`MeshletAgent`,
LocalSystem, `start=auto`), the same model ZeroTier uses for
`ZeroTierOneService`. That model separates the engine from the UI: the service
owns routes, adapters and the data plane, while the tray stays a user process
because its icon needs an interactive session.

One consequence is easy to miss. An empty `target_homes` means "the home of the
account this process runs as". For a user-session agent that is the human's home.
For a service it is LocalSystem's home — `%WINDIR%\system32\config\systemprofile`
— so the fragment is written somewhere no interactive `ssh` will ever read it,
and the user's config gains an `Include` for a path that never fills in. SSH
aliases then silently fail to resolve, with no error at any layer.

So on a service-hosted agent, name the interactive user's home explicitly:

```toml
[ssh_config_sync]
enabled = true
manage_include = true
target_homes = ["C:/Users/<user>"]
```

The agent detects the case (it warns once, naming `target_homes`, when the
resolved home is a system profile) rather than writing quietly into the system
profile. `scripts/migrate-to-service.ps1` prints the same reminder after
converting a host.

Migrating an existing host: earlier installs left several launchers active — the
HKCU Run agent entry from `install.ps1`, a boot/logon task, and in some cases the
service as well. Two agents then compete for the single-instance lock and for the
executable file, which makes both the running build and the resulting home
directory unpredictable. `scripts/migrate-to-service.ps1` converges a host to the
service alone (removing the redundant tasks and the HKCU Run agent entry, keeping
the tray entry), and `install.ps1` no longer re-creates the agent Run entry on
hosts where the service already exists.
