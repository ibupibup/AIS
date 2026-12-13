ALTER TABLE keys ADD COLUMN compromised_at timestamptz;
ALTER TABLE certificate_events ALTER COLUMN request_id DROP NOT NULL,
    ADD COLUMN emergency_actor_id bigint REFERENCES users,
    ADD CONSTRAINT event_origin CHECK (
        (request_id IS NOT NULL AND emergency_actor_id IS NULL) OR
        (kind='revoke' AND request_id IS NULL AND emergency_actor_id IS NOT NULL));
INSERT INTO schema_migrations VALUES ('010_compromise.sql') ON CONFLICT DO NOTHING;
