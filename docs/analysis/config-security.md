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
