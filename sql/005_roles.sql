CREATE TABLE IF NOT EXISTS schema_migrations(name text PRIMARY KEY);
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK(role IN ('user','security','system','ra_officer','auditor'));
INSERT INTO schema_migrations VALUES ('005_roles.sql') ON CONFLICT DO NOTHING;
