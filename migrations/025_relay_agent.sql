-- ADR-018 standalone relay-agent: scoped Bearer credentials (SHA-256 digest
-- only, `mlr_` prefix) and relay data-plane deployment receipts / handshake
-- evidence. The Controller never needs NET_ADMIN on a relay host.

CREATE TABLE relay_tokens (
    token_hash TEXT PRIMARY KEY,
    relay_id   TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
    network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX idx_relay_tokens_relay ON relay_tokens(relay_id);

CREATE TABLE relay_deployments (
    relay_id        TEXT PRIMARY KEY REFERENCES relays(id) ON DELETE CASCADE,
    network_id      TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    revision        INTEGER NOT NULL,
    plan_hash       TEXT NOT NULL,
    applied_at      TEXT NOT NULL,
    last_seen_at    TEXT NOT NULL,
    error           TEXT,
    peer_handshakes TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_relay_deployments_network ON relay_deployments(network_id);
