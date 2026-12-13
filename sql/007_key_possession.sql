ALTER TABLE keys ADD COLUMN pos_verified boolean NOT NULL DEFAULT false;
INSERT INTO schema_migrations VALUES ('007_key_possession.sql') ON CONFLICT DO NOTHING;
