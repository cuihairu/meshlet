-- ADR-017: External identity providers (OIDC / LDAP), external identities,
-- explicit group→role mappings (with grant provenance), and pending logins.
-- Local credentials stay untouched (rescue-account red line).

CREATE TABLE identity_providers (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    kind               TEXT NOT NULL CHECK (kind IN ('oidc', 'ldap')),
    enabled            INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    onboarding         TEXT NOT NULL DEFAULT 'disabled'
        CHECK (onboarding IN ('disabled', 'invite', 'pending', 'allowed')),
    -- OIDC settings (issuer is pinned; discovery must match it).
    issuer             TEXT,
    client_id          TEXT,
    client_secret      TEXT,
    -- LDAP settings (LDAPS or ldap:// + StartTLS only; cleartext refused).
    ldap_url           TEXT,
    ldap_starttls      INTEGER NOT NULL DEFAULT 0 CHECK (ldap_starttls IN (0, 1)),
    ldap_bind_dn       TEXT,
    ldap_bind_password TEXT,
    ldap_user_base     TEXT,
    ldap_user_filter   TEXT,
    ldap_group_base    TEXT,
    ldap_group_filter  TEXT,
    ldap_group_attr    TEXT NOT NULL DEFAULT 'memberOf',
    ldap_id_attr       TEXT,
    -- Shared claim/attribute settings.
    groups_claim       TEXT NOT NULL DEFAULT 'groups',
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

CREATE TABLE external_identities (
    provider_id  TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    -- Durable external key: OIDC `iss|sub`, LDAP `entryUUID` / `objectGUID`.
    -- Email is a display attribute only and is NEVER used for auto-binding.
    external_key TEXT NOT NULL,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name TEXT,
    email        TEXT,
    created_at   TEXT NOT NULL,
    PRIMARY KEY (provider_id, external_key),
    UNIQUE (provider_id, user_id)
);
CREATE INDEX idx_external_identities_user ON external_identities(user_id);

CREATE TABLE group_role_mappings (
    id            TEXT PRIMARY KEY,
    provider_id   TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    group_name    TEXT NOT NULL,
    -- Group mappings can grant Admin/Member or a network role, NEVER Owner
    -- of the instance (anti-lockout / no second Owner via directory groups).
    instance_role TEXT CHECK (instance_role IN ('admin', 'member')),
    network_id    TEXT REFERENCES networks(id) ON DELETE CASCADE,
    network_role  TEXT CHECK (network_role IN ('owner', 'admin', 'viewer')),
    created_by    TEXT NOT NULL REFERENCES users(id),
    created_at    TEXT NOT NULL,
    CHECK (instance_role IS NOT NULL OR network_role IS NOT NULL)
);
CREATE INDEX idx_group_role_mappings_provider ON group_role_mappings(provider_id);

CREATE TABLE pending_external_logins (
    provider_id    TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    external_key   TEXT NOT NULL,
    email          TEXT,
    display_name   TEXT,
    groups_json    TEXT NOT NULL DEFAULT '[]',
    first_seen_at  TEXT NOT NULL,
    last_seen_at   TEXT NOT NULL,
    PRIMARY KEY (provider_id, external_key)
);

-- Provenance of role grants: `local` vs `provider:<id>:<group>` so group-based
-- grants are auditable and revocable without touching local grants.
CREATE TABLE role_grants (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope      TEXT NOT NULL,
    role       TEXT NOT NULL,
    source     TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    PRIMARY KEY (user_id, scope, source)
);
CREATE INDEX idx_role_grants_user ON role_grants(user_id);
