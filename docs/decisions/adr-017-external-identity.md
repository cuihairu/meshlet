# ADR-017: External Identity Providers (OIDC / LDAP)

Status: Accepted 2026-12-15 (source: docs/analysis/architecture-review-2026-12-15.md §6.5); login-time slice implemented 2026-12-17 (migration `023_external_identity.sql`, `meshlet_domain::auth::external`, `auth::oidc` / `auth::ldap` / `auth::external_store` / `auth::external`; SCIM / scheduled sync remains deferred below)

## Context

ADR-016 defines accounts and roles but assumes local credentials only. Target
users (small teams, self-hosters with an existing directory, corporate labs) need
to authenticate against infrastructure they already run — an OIDC provider
(Keycloak, Authentik, Entra ID, Google Workspace) or an LDAP directory — without
rebuilding authorization there. NetBird's OIDC+multi-tenancy is the closest
competitor capability; Meshlet needs parity to be considered in that segment.

Authorization must remain internal: external providers answer "who is this",
Meshlet answers "what may they do".

## Decision

### Model

- **IdentityProvider** — configured connection: `oidc` or `ldap`, with its
  settings, status (enabled/disabled), and an `onboarding` policy.
- **ExternalIdentity** — a provider subject linked to an internal Account. The
  durable external key is `issuer+sub` (OIDC) or `entryUUID`/`objectGUID` (LDAP).
  Email/display-name are display attributes only — **never** used for automatic
  account binding (an email change at the provider must not take over an
  account).
- **RoleGrant** — every role (instance- or network-level) records its source:
  `local` or `<provider, group>` so revocation of a group mapping is auditable.

### OIDC boundary

- Authorization Code flow with PKCE only (no implicit, no password grant).
- Validate `state`, `nonce`, `iss`, `aud`, signature against JWKS with key
  rotation; pin the configured issuer — never trust issuer/keys from the
  discovery response alone beyond the pinned metadata.
- Token handling stays server-side; the browser session is Meshlet's own
  (ADR-010), not the provider's tokens.

### LDAP boundary

- Service-account bind → search for the user → bind as the user with their
  password to verify → read group membership.
- Transport must be LDAPS or StartTLS (plain `ldap://` in the clear is refused,
  mirroring the P0 cleartext-HTTP rule for the control plane).
- User passwords are verified by bind and never stored or logged.

### Onboarding policy

- Per-provider `onboarding = disabled | invite | pending | allowed`:
  - `disabled` — provider authenticates only already-linked accounts.
  - `invite` — a local invitation must exist before the external login creates
    (or links) an account.
  - `pending` — external logins land in a pending queue an Instance Admin
    approves.
  - `allowed` — first successful login creates an account with no network
    permissions (per ADR-016 defaults).
- This policy is independent of the instance registration mode (ADR-016): an
  instance can be `closed` for local registration while `allowed` for a trusted
  corporate provider.

### Group mapping

- Explicitly configured `provider group → Meshlet role` mappings only; no
  wildcard "all directory users are Admins".
- Mappings are revocable and cannot grant the mapped role to anyone beyond the
  mapper's own authority, and can never violate ADR-016 anti-lockout invariants
  (a mapping must not be able to create a second Owner or demote the last one).

### Rescue account

- A local Instance Owner account with a strong password + TOTP **must** remain
  usable even when all external providers are down or misconfigured. External
  failure never degrades into a locked-out deployment.
- Local login is never disabled wholesale by enabling a provider.

### Deferred

- SCIM / scheduled directory synchronization for account lifecycle (deprovision
  on directory delete) is out of scope for the first iteration; the initial
  scope is login-time authentication + group mapping only.

## Consequences

- A new provider row + login endpoint + link/unlink flow in the console; local
  credential path stays as-is and as the rescue path.
- `issuer+sub` / `entryUUID` as keys means an account can hold at most one
  external identity per provider; re-linking after a directory rebuild is a
  manual admin action (documented, not auto-merged).
- LDAP adds an operational dependency (service account, CA trust for StartTLS);
  provider status must surface in the console (healthy / degraded / failing) so
  "login broken" is diagnosable without reading server logs.
- Group mapping gives directory groups real power over Meshlet — mappings are
  therefore part of the audit trail (who created/changed the mapping, when).

## Revisit

If account lifecycle sync becomes a hard requirement (offboarding latency
matters), promote SCIM from deferred to in-scope. If a second provider type
appears (SAML, reverse proxy auth headers / oauth2-proxy), extend the
IdentityProvider table rather than adding parallel login paths — the
ExternalIdentity + RoleGrant model should absorb them unchanged.
