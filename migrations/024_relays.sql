-- ADR-018: Relay / Connector objects and sticky device→home-relay assignment.
-- Single-hub deployments are the one-relay case and keep working unchanged.

CREATE TABLE relays (
    id              TEXT PRIMARY KEY,
    network_id      TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    public_key      TEXT NOT NULL,
    overlay_address TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'draining', 'down')),
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE (network_id, name),
    UNIQUE (network_id, public_key),
    UNIQUE (network_id, overlay_address)
);
CREATE INDEX idx_relays_network ON relays(network_id);

CREATE TABLE relay_connectors (
    id         TEXT PRIMARY KEY,
    relay_id   TEXT NOT NULL REFERENCES relays(id) ON DELETE CASCADE,
    transport  TEXT NOT NULL CHECK (transport IN ('wg_udp', 'quic', 'wss', 'tls_443')),
    host       TEXT NOT NULL,
    port       INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    created_at TEXT NOT NULL,
    UNIQUE (relay_id, transport, host, port)
);
CREATE INDEX idx_relay_connectors_relay ON relay_connectors(relay_id);

CREATE TABLE device_home_relays (
    network_id     TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    device_id      TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    home_relay_id  TEXT NOT NULL REFERENCES relays(id),
    backup_relay_id TEXT REFERENCES relays(id),
    assigned_at    TEXT NOT NULL,
    PRIMARY KEY (network_id, device_id)
);
