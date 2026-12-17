-- ADR-016: Account model, RBAC (instance + network roles) and registration policy.
-- Existing single-operator deployments are a behavioral no-op: the earliest
-- account becomes Instance Owner, every existing network gets that Owner as
-- its network Owner, and registration defaults to `closed`.

ALTER TABLE users ADD COLUMN instance_role TEXT NOT NULL DEFAULT 'member'
    CHECK (instance_role IN ('owner', 'admin', 'member'));
ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'deactivated'));
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0
    CHECK (must_change_password IN (0, 1));

ALTER TABLE networks ADD COLUMN owner_id TEXT REFERENCES users(id);

CREATE TABLE network_members (
    network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'viewer')),
    granted_by TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    PRIMARY KEY (network_id, user_id)
);
CREATE INDEX idx_network_members_user ON network_members(user_id);

CREATE TABLE registration_policy (
    id                       INTEGER PRIMARY KEY CHECK (id = 1),
    mode                     TEXT NOT NULL DEFAULT 'closed'
        CHECK (mode IN ('closed', 'invite', 'open')),
    require_device_approval  INTEGER NOT NULL DEFAULT 1
        CHECK (require_device_approval IN (0, 1)),
    updated_at               TEXT,
    updated_by               TEXT REFERENCES users(id)
);
INSERT INTO registration_policy (id, mode, require_device_approval) VALUES (1, 'closed', 1);

CREATE TABLE account_invitations (
    id            TEXT PRIMARY KEY,
    token_hash    TEXT NOT NULL UNIQUE,
    email         TEXT,
    instance_role TEXT NOT NULL DEFAULT 'member'
        CHECK (instance_role IN ('owner', 'admin', 'member')),
    network_id    TEXT REFERENCES networks(id) ON DELETE CASCADE,
    network_role  TEXT CHECK (network_role IN ('owner', 'admin', 'viewer')),
    invited_by    TEXT NOT NULL REFERENCES users(id),
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    used_at       TEXT,
    revoked_at    TEXT
);
CREATE INDEX idx_account_invitations_inviter ON account_invitations(invited_by);

-- Backfill: promote the earliest account to Instance Owner and make it the
-- Owner of every pre-existing network that has no member rows yet.
UPDATE users SET instance_role = 'owner'
WHERE id = (SELECT id FROM users ORDER BY created_at, id LIMIT 1)
  AND NOT EXISTS (SELECT 1 FROM users WHERE instance_role = 'owner');

INSERT INTO network_members (network_id, user_id, role, granted_by, created_at)
SELECT n.id, u.id, 'owner', u.id, n.created_at
FROM networks n
CROSS JOIN (
    SELECT id FROM users WHERE instance_role = 'owner' ORDER BY created_at, id LIMIT 1
) u
WHERE NOT EXISTS (SELECT 1 FROM network_members m WHERE m.network_id = n.id);

UPDATE networks SET owner_id = (
    SELECT m.user_id FROM network_members m
    WHERE m.network_id = networks.id AND m.role = 'owner'
    ORDER BY m.created_at, m.user_id LIMIT 1
) WHERE owner_id IS NULL;
