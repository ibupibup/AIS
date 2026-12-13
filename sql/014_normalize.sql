CREATE TABLE key_material (
    fingerprint text PRIMARY KEY CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    algorithm text NOT NULL REFERENCES algorithms,
    public_der bytea UNIQUE,
    CHECK (public_der IS NULL OR fingerprint = encode(sha256(public_der), 'hex'))
);
INSERT INTO key_material
SELECT DISTINCT fingerprint, algorithm, public_der FROM keys WHERE public_der IS NOT NULL;
INSERT INTO key_material
SELECT DISTINCT fingerprint, algorithm, NULL::bytea FROM keys WHERE public_der IS NULL
ON CONFLICT DO NOTHING;
DO $$
DECLARE registry_sql text := pg_get_viewdef('registry'::regclass);
BEGIN
    IF EXISTS (SELECT FROM keys JOIN key_material USING (fingerprint)
               WHERE keys.algorithm <> key_material.algorithm) THEN
        RAISE EXCEPTION 'Conflicting algorithms for the same key fingerprint';
    END IF;
    ALTER TABLE keys RENAME TO key_registrations;
    ALTER TABLE key_registrations ADD COLUMN has_public_material boolean NOT NULL DEFAULT false,
        ADD FOREIGN KEY (fingerprint) REFERENCES key_material;
    UPDATE key_registrations SET has_public_material = true WHERE public_der IS NOT NULL;
    CREATE VIEW keys AS SELECT reg.id, reg.owner_id, reg.label, material.algorithm,
        reg.fingerprint, reg.expires_on, reg.source_name,
        CASE WHEN reg.has_public_material THEN material.public_der END AS public_der,
        reg.pos_verified, reg.compromised_at
        FROM key_registrations reg JOIN key_material material USING (fingerprint);
    EXECUTE 'CREATE OR REPLACE VIEW registry AS ' || registry_sql;
    ALTER TABLE key_registrations DROP COLUMN algorithm, DROP COLUMN public_der;
END $$;

ALTER TABLE requests RENAME TO request_headers;
ALTER TABLE request_headers
    ADD COLUMN issue_id bigint GENERATED ALWAYS AS (CASE WHEN kind='issue' THEN id END) STORED UNIQUE,
    ADD COLUMN renewal_id bigint GENERATED ALWAYS AS (CASE WHEN kind='renew' THEN id END) STORED UNIQUE,
    ADD COLUMN revocation_id bigint GENERATED ALWAYS AS (CASE WHEN kind='revoke' THEN id END) STORED UNIQUE;
CREATE TABLE issue_requests (
    request_id bigint PRIMARY KEY REFERENCES request_headers(issue_id) ON DELETE CASCADE,
    ca_id bigint NOT NULL REFERENCES authorities,
    key_id bigint NOT NULL REFERENCES key_registrations
);
CREATE TABLE renewal_requests (
    request_id bigint PRIMARY KEY REFERENCES request_headers(renewal_id) ON DELETE CASCADE,
    target_id bigint NOT NULL REFERENCES certificates,
    new_key_id bigint NOT NULL REFERENCES key_registrations
);
CREATE TABLE revocation_requests (
    request_id bigint PRIMARY KEY REFERENCES request_headers(revocation_id) ON DELETE CASCADE,
    target_id bigint NOT NULL REFERENCES certificates
);
DO $$
BEGIN
    IF EXISTS (SELECT FROM request_headers req JOIN certificates cert ON cert.id=req.target_id
               WHERE req.ca_id<>cert.ca_id OR (req.kind='revoke' AND req.key_id<>cert.key_id)) THEN
        RAISE EXCEPTION 'Request parameters conflict with target certificate';
    END IF;
END $$;
INSERT INTO issue_requests SELECT id,ca_id,key_id FROM request_headers WHERE kind='issue';
INSERT INTO renewal_requests SELECT id,target_id,key_id FROM request_headers WHERE kind='renew';
INSERT INTO revocation_requests SELECT id,target_id FROM request_headers WHERE kind='revoke';
ALTER TABLE request_headers
    ADD FOREIGN KEY (issue_id) REFERENCES issue_requests DEFERRABLE INITIALLY DEFERRED,
    ADD FOREIGN KEY (renewal_id) REFERENCES renewal_requests DEFERRABLE INITIALLY DEFERRED,
    ADD FOREIGN KEY (revocation_id) REFERENCES revocation_requests DEFERRABLE INITIALLY DEFERRED,
    DROP COLUMN ca_id, DROP COLUMN key_id, DROP COLUMN target_id;
CREATE INDEX renewal_target ON renewal_requests(target_id);
CREATE INDEX revocation_target ON revocation_requests(target_id);
CREATE VIEW requests AS
SELECT hdr.id,hdr.kind,hdr.created_by,hdr.reason,hdr.state,hdr.created_at,hdr.approved_by,
       hdr.executed_by,hdr.operation_uuid,coalesce(iss.ca_id,cert.ca_id) AS ca_id,
       coalesce(iss.key_id,ren.new_key_id,cert.key_id) AS key_id,cert.id AS target_id
FROM request_headers hdr
LEFT JOIN issue_requests iss ON iss.request_id=hdr.issue_id
LEFT JOIN renewal_requests ren ON ren.request_id=hdr.renewal_id
LEFT JOIN revocation_requests rev ON rev.request_id=hdr.revocation_id
LEFT JOIN certificates cert ON cert.id=coalesce(ren.target_id,rev.target_id);
DO $$
DECLARE workflow text := pg_get_functiondef('process_request(bigint,text,bigint,timestamptz,text,text,date)'::regprocedure);
BEGIN
    workflow := replace(workflow,'SELECT * INTO STRICT r FROM requests WHERE id=p_id FOR UPDATE;',
        'PERFORM id FROM request_headers WHERE id=p_id FOR UPDATE; SELECT * INTO STRICT r FROM requests WHERE id=p_id;');
    EXECUTE replace(workflow,'UPDATE requests SET state','UPDATE request_headers SET state');
END $$;
