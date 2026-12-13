ALTER TABLE requests RENAME COLUMN creator_id TO created_by;
ALTER TABLE requests ADD COLUMN approved_by bigint REFERENCES users,
                     ADD COLUMN executed_by bigint REFERENCES users;
UPDATE requests r SET approved_by=e.actor_id FROM request_events e WHERE e.request_id=r.id AND e.state='approved';
UPDATE requests r SET executed_by=e.actor_id FROM request_events e WHERE e.request_id=r.id AND e.state='done';
ALTER TABLE requests ADD CONSTRAINT distinct_request_actors CHECK
    (created_by IS DISTINCT FROM approved_by AND created_by IS DISTINCT FROM executed_by
     AND (approved_by IS NULL OR executed_by IS NULL OR approved_by<>executed_by)) NOT VALID;
INSERT INTO schema_migrations VALUES ('006_request_actors.sql') ON CONFLICT DO NOTHING;
