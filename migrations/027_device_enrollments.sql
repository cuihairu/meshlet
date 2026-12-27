-- A machine fingerprint is a lookup hint only. The request secret stays on the agent.
CREATE TABLE device_enrollments (
    token_hash TEXT PRIMARY KEY REFERENCES agent_tokens(token_hash) ON DELETE CASCADE,
    network_id TEXT NOT NULL REFERENCES networks(id),
    machine_fingerprint TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    replaces_id TEXT
);
CREATE INDEX idx_enrollment_machine ON device_enrollments(network_id, machine_fingerprint);
