-- One live verdict per device, independent of acknowledged journal runs.
CREATE TABLE netcheck_current (
    network_id   TEXT NOT NULL REFERENCES networks(id),
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    collected_at TEXT,
    overall      TEXT NOT NULL,
    score        INTEGER NOT NULL,
    reported_at  TEXT NOT NULL,
    PRIMARY KEY (network_id, device_id)
);

-- Ignore the device clock for ordering if it is more than five minutes ahead of the Hub.
DROP INDEX idx_netcheck_collected;
CREATE INDEX idx_netcheck_collected ON netcheck_runs(
    network_id,
    CASE WHEN julianday(collected_at) <= julianday(reported_at, '+5 minutes')
         THEN julianday(collected_at) ELSE julianday(reported_at) END DESC,
    id DESC
);
