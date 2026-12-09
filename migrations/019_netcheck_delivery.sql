ALTER TABLE netcheck_runs ADD COLUMN report_id TEXT;

CREATE UNIQUE INDEX idx_netcheck_report ON netcheck_runs(network_id, device_id, report_id);
CREATE INDEX idx_netcheck_collected ON netcheck_runs(
    network_id, COALESCE(julianday(collected_at), julianday(reported_at)) DESC, id DESC
);
