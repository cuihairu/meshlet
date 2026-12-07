-- meshlet schema v0.0.18 (NET-DIAG-2/3: per-device netcheck verdict ledger).
-- The agent classifies each heartbeat's network snapshot into a NetCheckVerdict
-- (overall + 0-100 score + named findings) and ships it in the diagnostics
-- field. This table keeps a time-series of those verdicts so the console can
-- aggregate them across devices into layered fault statistics — which findings
-- keep co-occurring with degraded/down runs, per-device score trends, overall
-- distribution — all without replaying raw route/interface snapshots.
--
-- `findings` is stored as a JSON array of {id, severity, title} (only the
-- aggregation keys; the full cause/remediation text lives in the client
-- dictionaries, not duplicated per row).
CREATE TABLE netcheck_runs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id   TEXT NOT NULL REFERENCES networks(id),
    device_id    TEXT NOT NULL,
    collected_at TEXT,
    overall      TEXT NOT NULL,
    score        INTEGER NOT NULL,
    findings     TEXT NOT NULL DEFAULT '[]',
    reported_at  TEXT NOT NULL
);

-- Aggregates read "latest N rows for a network" and "per-device recent rows";
-- both walk this index.
CREATE INDEX idx_netcheck_network ON netcheck_runs(network_id, id);
CREATE INDEX idx_netcheck_device ON netcheck_runs(network_id, device_id, id);
