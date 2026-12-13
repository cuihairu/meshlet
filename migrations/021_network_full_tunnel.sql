-- ADR-015 full tunnel (per-network): 0/1, default 0. Existing rows keep the
-- pre-full-tunnel behavior (overlay/LAN routes only).
ALTER TABLE networks ADD COLUMN full_tunnel INTEGER NOT NULL DEFAULT 0;
