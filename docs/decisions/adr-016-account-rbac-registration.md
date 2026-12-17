# ADR-016: Account Model, RBAC, and Registration Policy

Status: Accepted 2026-12-15 (source: docs/analysis/architecture-review-2026-12-15.md §6.4); server/domain slice implemented 2026-12-17 (migration `022_account_rbac.sql`, `meshlet_domain::auth::rbac`, `auth::rbac_store` / `auth::accounts`, network-role enforcement across `/networks/{id}/*`)

## Context

The current control plane authenticates operators but has no explicit account/role
model: registration is effectively open-or-closed per deployment with no graduated
policy, there is no separation between instance-level administration and
network-level business data, and "who can create accounts / networks / relays" is
implicit in whoever holds a session. The target architecture (§6 of the 2026-12-15
review) splits Account from Network and requires multi-account operation — the
permission model must exist before that split lands, otherwise every new endpoint
inherits ad-hoc authorization.

Related decisions: ADR-010 (console auth/enrollment) and ADR-011 (device
self-registration) cover *device* onboarding; this ADR covers *human account*
lifecycle and authorization and does not modify the device flows.

## Decision

### Roles

**Instance level** (the deployment itself):

- **Instance Owner** — registration switch, authentication policy, appointing
  Admins, ownership transfer. Seeded by the first account created during
  initialization; the initialization window then closes permanently.
- **Instance Admin** — create accounts, create networks and assign their Owner,
  relay registration approval, operational tasks. Admins do **not** automatically
  receive business data of every network, and can neither appoint other Admins nor
  change the registration policy.
- **Regular Account** — no instance-wide power by default.

**Network level** (per Network object):

- **Network Owner** — full control including transfer and deletion.
- **Network Admin** — approval, routing, publishing, relay assignment, revision
  rollback.
- **Network Viewer** — read-only topology/status.

A new account starts with **no** network permissions.

### Registration policy

- `mode = closed | invite | open`; `open` may additionally require per-device
  approval (ties into ADR-011).
- After the first (Owner) account is initialized the default mode is `closed`.
- Admin-created accounts use a one-time activation link or a random password
  forced to change at first login.
- Invitations are one-time, time-limited, revocable, and can never grant a role
  higher than the inviter's own.

### Three registration streams (kept separate)

1. **Account registration** — governed by the instance Owner/Admin.
2. **Device enrollment** — Network Admin governs (invite token + approval, per
   ADR-011).
3. **Relay registration** — Instance Admin registers the relay process; the
   Network Owner authorizes it into a network.

The four credential kinds — Device, Relay, Session, management-API token — are
distinct and never inherit each other's scope.

### Anti-lockout rules

- The first account is the Owner and the self-registration window closes after it.
- The last remaining Owner cannot be deactivated or downgraded.
- Deactivating an account revokes its Session and API tokens immediately but does
  not touch that account's devices or tunnels.
- The sole Owner of a network must transfer ownership before being deactivated.
- Authorization is enforced in server-side extractors/services; hiding controls in
  the frontend is not enforcement.

## Consequences

- Every mutating endpoint gains an explicit role check before the Account/Network
  split (ADR-018) starts moving code; cheap now, expensive later.
- `mode=closed` as the post-init default keeps existing single-operator
  deployments behaviorally unchanged — migration is a no-op for current rows.
- Admin-but-not-Owner asymmetry means some instance operations are deliberately
  unavailable to Admins; the console must surface this rather than failing at
  submit time.
- Anti-lockout rules are invariants, not UI checks: they need server-side tests
  (last-Owner deactivation must be rejected, higher-role invitation must be
  clamped).
- MeshState write-path convergence to network-scoped mutations (review §7.4) is a
  prerequisite for network-level roles to be *meaningful*, not just declared.

## Revisit

If deployments demand delegated instance administration (e.g. a "security admin"
role), add instance roles as a table extension rather than overloading Admin. If
device enrollment and account registration converge in practice (single-operator
home users), keep the streams separate in the model but allow a console shortcut
that composes them — the server-side distinction stays.
