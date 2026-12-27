ALTER TABLE device_enrollments ADD COLUMN automatic INTEGER NOT NULL DEFAULT 0;
-- Keep a denial receipt so an unattended client polling after a rejection
-- cannot silently create another application.
CREATE TABLE denied_enrollments (
    token_hash TEXT PRIMARY KEY,
    network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE
);
