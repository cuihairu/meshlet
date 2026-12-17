-- ADR-018 §6.2: per-relay 32-byte HMAC key (64 lowercase hex chars) used by
-- the Controller to mint short-lived UDP-over-TLS path tickets and by that
-- relay's standalone relay-agent to verify them. Never exposed in console
-- RelayView / OpenAPI relay listings; backfilled on boot for pre-026 rows.
ALTER TABLE relays ADD COLUMN ingress_hmac_key TEXT NOT NULL DEFAULT '';
