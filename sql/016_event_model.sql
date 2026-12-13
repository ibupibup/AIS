CREATE TEMP TABLE previous_requests ON COMMIT DROP AS SELECT * FROM requests;
CREATE TEMP TABLE previous_certificates ON COMMIT DROP AS SELECT * FROM certificates;
DROP VIEW requests, registry;
DROP TRIGGER invalidate_crl ON certificates;
ALTER TABLE certificates RENAME TO certificate_records;
ALTER TABLE certificate_records ADD UNIQUE(id,serial);
CREATE TABLE certificate_pems (
    certificate_id bigint PRIMARY KEY,
    serial text UNIQUE NOT NULL,
    pem text NOT NULL CHECK(trim(pem)<>''),
    FOREIGN KEY(certificate_id,serial) REFERENCES certificate_records(id,serial)
);
INSERT INTO certificate_pems SELECT id,serial,pem FROM certificate_records WHERE pem IS NOT NULL;
CREATE SEQUENCE certificate_history_id;
SELECT setval('certificate_history_id',coalesce(max(id),1),max(id) IS NOT NULL) FROM certificate_events;
ALTER TABLE certificate_records ADD COLUMN issued_at timestamptz, ADD COLUMN event_id bigint UNIQUE;
UPDATE certificate_records cert SET issued_at=ev.at,event_id=ev.id FROM certificate_events ev
WHERE ev.certificate_id=cert.id AND ev.request_id=cert.request_id AND ev.kind='issue';
ALTER TABLE certificate_records ALTER issued_at SET NOT NULL, ALTER event_id SET NOT NULL,
    ALTER event_id SET DEFAULT nextval('certificate_history_id');
CREATE TABLE certificate_revocations (
    certificate_id bigint PRIMARY KEY REFERENCES certificate_records,
    event_id bigint UNIQUE NOT NULL DEFAULT nextval('certificate_history_id'),
    revoked_at timestamptz NOT NULL DEFAULT now(),
    request_id bigint UNIQUE REFERENCES request_headers,
    emergency_actor_id bigint REFERENCES users,
    CHECK(num_nonnulls(request_id,emergency_actor_id)=1)
);
INSERT INTO certificate_revocations SELECT certificate_id,id,at,request_id,emergency_actor_id
FROM certificate_events WHERE kind='revoke';
DROP TABLE certificate_events;
ALTER TABLE certificate_records DROP COLUMN pem, DROP COLUMN revoked_at,
    DROP COLUMN revoked_reason, DROP COLUMN key_id;
CREATE VIEW certificate_lineage AS
SELECT cert.id AS cert_id,cert.ca_id,coalesce(iss.key_id,ren.new_key_id) AS key_id
FROM certificate_records cert
LEFT JOIN issue_requests iss ON iss.request_id=cert.request_id
LEFT JOIN renewal_requests ren ON ren.request_id=cert.request_id;
CREATE VIEW certificates AS
SELECT cert.id,cert.serial,cert.ca_id,cl.key_id,cert.request_id,cert.valid_from,cert.valid_until,
       signed.pem,rev.revoked_at,CASE WHEN rev.emergency_actor_id IS NOT NULL THEN 'key_compromise'
           WHEN hdr.kind='renew' THEN 'superseded' ELSE hdr.reason END AS revoked_reason
FROM certificate_records cert JOIN certificate_lineage cl ON cl.cert_id=cert.id
LEFT JOIN certificate_pems signed ON signed.certificate_id=cert.id
LEFT JOIN certificate_revocations rev ON rev.certificate_id=cert.id
LEFT JOIN request_headers hdr ON hdr.id=rev.request_id;
CREATE VIEW certificate_events AS
SELECT event_id AS id,id AS certificate_id,'issue'::text AS kind,request_id,issued_at AS at,NULL::bigint AS emergency_actor_id FROM certificate_records
UNION ALL SELECT event_id,certificate_id,'revoke',request_id,revoked_at,emergency_actor_id FROM certificate_revocations;
CREATE INDEX request_events_latest ON request_events(request_id,id DESC);
CREATE VIEW requests AS
SELECT hdr.id,hdr.kind,opened.actor_id AS created_by,hdr.reason,latest.state,opened.at AS created_at,
       approved.actor_id AS approved_by,done.actor_id AS executed_by,hdr.operation_uuid,
       coalesce(iss.ca_id,cl.ca_id) AS ca_id,coalesce(iss.key_id,ren.new_key_id,cl.key_id) AS key_id,
       coalesce(ren.target_id,rev.target_id) AS target_id
FROM request_headers hdr
LEFT JOIN issue_requests iss ON iss.request_id=hdr.id
LEFT JOIN renewal_requests ren ON ren.request_id=hdr.id
LEFT JOIN revocation_requests rev ON rev.request_id=hdr.id
LEFT JOIN certificate_lineage cl ON cl.cert_id=coalesce(ren.target_id,rev.target_id)
JOIN request_events opened ON opened.request_id=hdr.id AND opened.state='new'
LEFT JOIN request_events approved ON approved.request_id=hdr.id AND approved.state='approved'
LEFT JOIN request_events done ON done.request_id=hdr.id AND done.state='done'
JOIN LATERAL (SELECT state FROM request_events WHERE request_id=hdr.id ORDER BY id DESC LIMIT 1) latest ON true;
DO $$
BEGIN
    IF EXISTS (SELECT * FROM previous_requests EXCEPT SELECT * FROM requests)
       OR EXISTS (SELECT * FROM previous_certificates EXCEPT SELECT * FROM certificates) THEN
        RAISE EXCEPTION 'Stored lifecycle data differs from event history; migration rolled back';
    END IF;
END $$;
ALTER TABLE request_headers DROP COLUMN created_by,DROP COLUMN approved_by,DROP COLUMN executed_by,
    DROP COLUMN state,DROP COLUMN created_at;
ALTER TABLE request_headers ADD COLUMN initial_state text GENERATED ALWAYS AS ('new'::text) STORED,
    ADD FOREIGN KEY (id,initial_state) REFERENCES request_events(request_id,state)
    DEFERRABLE INITIALLY DEFERRED;
CREATE VIEW registry AS
SELECT c.id,c.serial,c.ca_id,c.key_id,c.request_id,c.valid_from,c.valid_until,a.name AS authority,
       k.owner_id,o.name AS owner,k.label AS key_label,k.algorithm,k.fingerprint,k.expires_on AS key_until,
       CASE WHEN c.revoked_at IS NOT NULL THEN 'revoked' WHEN current_date<c.valid_from THEN 'future'
            WHEN current_date>c.valid_until THEN 'expired' ELSE 'active' END AS status
FROM certificates c JOIN authorities a ON a.id=c.ca_id JOIN keys k ON k.id=c.key_id JOIN owners o ON o.id=k.owner_id;
CREATE TRIGGER invalidate_crl AFTER INSERT OR UPDATE OR DELETE ON certificate_revocations
FOR EACH STATEMENT EXECUTE FUNCTION invalidate_crl();
CREATE TRIGGER invalidate_crl AFTER INSERT OR UPDATE OR DELETE ON certificate_pems
FOR EACH STATEMENT EXECUTE FUNCTION invalidate_crl();
CREATE TRIGGER invalidate_crl AFTER UPDATE OF serial,ca_id OR DELETE ON certificate_records
FOR EACH STATEMENT EXECUTE FUNCTION invalidate_crl();
CREATE OR REPLACE FUNCTION process_request(
    p_id     bigint,
    p_action text,
    p_actor  bigint,
    p_at     timestamptz,
    p_pem    text,
    p_serial text,
    p_until  date
) RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    r               request_headers%rowtype;
    c               certificate_records%rowtype;
    v_state         text;
    v_created_by    bigint;
    v_approved_by   bigint;
    v_ca_id         bigint;
    v_key_id        bigint;
    v_target_id     bigint;
    v_target_key_id bigint;
    dest            bigint;
    next_state      text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_actor AND active AND role = 'ra_officer') THEN
        RAISE EXCEPTION 'Требуются права оператора УЦ' USING ERRCODE = '42501';
    END IF;

    SELECT * INTO STRICT r FROM request_headers WHERE id = p_id FOR UPDATE;

    SELECT actor_id INTO v_created_by  FROM request_events WHERE request_id = p_id AND state = 'new';
    SELECT actor_id INTO v_approved_by FROM request_events WHERE request_id = p_id AND state = 'approved';
    SELECT state    INTO v_state       FROM request_events WHERE request_id = p_id ORDER BY id DESC LIMIT 1;

    IF p_action IN ('approve', 'reject', 'execute') AND v_created_by = p_actor THEN
        RAISE EXCEPTION 'Создатель не может обработать свою заявку' USING ERRCODE = '42501';
    END IF;
    IF p_action = 'execute' AND v_approved_by = p_actor THEN
        RAISE EXCEPTION 'Исполнение требует второго оператора УЦ' USING ERRCODE = '42501';
    END IF;

    IF p_action = 'approve' AND v_state = 'new' THEN
        next_state := 'approved';
    ELSIF p_action = 'reject' AND v_state = 'new' THEN
        next_state := 'rejected';
    ELSIF p_action = 'execute' AND v_state = 'approved' THEN
        IF r.kind = 'revoke' THEN
            SELECT target_id INTO STRICT v_target_id FROM revocation_requests WHERE request_id = p_id;
            SELECT * INTO STRICT c FROM certificate_records WHERE id = v_target_id FOR UPDATE;
            IF EXISTS (SELECT 1 FROM certificate_revocations WHERE certificate_id = c.id) THEN
                RAISE EXCEPTION 'Отзыв невозможен';
            END IF;
            IF c.issued_at > p_at THEN
                RAISE EXCEPTION 'Отзыв должен следовать за выпуском';
            END IF;
            INSERT INTO certificate_revocations(certificate_id, revoked_at, request_id)
            VALUES (c.id, p_at, p_id);
        ELSE
            IF r.kind = 'issue' THEN
                SELECT ca_id, key_id INTO STRICT v_ca_id, v_key_id
                FROM issue_requests WHERE request_id = p_id;
            ELSE
                SELECT target_id, new_key_id INTO STRICT v_target_id, v_key_id
                FROM renewal_requests WHERE request_id = p_id;
                SELECT * INTO STRICT c FROM certificate_records WHERE id = v_target_id FOR UPDATE;
                SELECT ca_id, key_id INTO STRICT v_ca_id, v_target_key_id
                FROM certificate_lineage WHERE cert_id = c.id;
                IF (SELECT owner_id FROM key_registrations WHERE id = v_target_key_id) <>
                   (SELECT owner_id FROM key_registrations WHERE id = v_key_id) THEN
                    RAISE EXCEPTION 'Исходный сертификат не соответствует заявке';
                END IF;
                IF EXISTS (SELECT 1 FROM certificate_revocations WHERE certificate_id = c.id) THEN
                    RAISE EXCEPTION 'Исходный сертификат уже отозван';
                END IF;
            END IF;

            IF EXISTS (SELECT 1 FROM key_registrations WHERE id = v_key_id AND expires_on < p_at::date) THEN
                RAISE EXCEPTION 'ключ истёк' USING ERRCODE = 'P0400';
            END IF;
            PERFORM id FROM authorities WHERE id = v_ca_id AND active FOR SHARE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'УЦ отключён для выпуска';
            END IF;
            IF p_pem IS NULL OR p_serial IS NULL OR p_until IS NULL THEN
                RAISE EXCEPTION 'Требуется подписанный сертификат';
            END IF;

            IF r.kind = 'renew' THEN
                INSERT INTO certificate_revocations(certificate_id, revoked_at, request_id)
                VALUES (c.id, p_at, p_id);
            END IF;

            INSERT INTO certificate_records(request_id, ca_id, serial, valid_from, valid_until, issued_at)
            VALUES (p_id, v_ca_id, p_serial, p_at::date, p_until, p_at)
            RETURNING id INTO dest;

            INSERT INTO certificate_pems(certificate_id, serial, pem)
            VALUES (dest, p_serial, convert_from(decode(p_pem, 'base64'), 'UTF8'));
        END IF;

        next_state := 'done';
    ELSE
        RAISE EXCEPTION 'Переход недоступен для текущего статуса заявки';
    END IF;

    INSERT INTO request_events(request_id, state, actor_id, at)
    VALUES (r.id, next_state, p_actor, p_at);

    INSERT INTO audit(actor_id, action, detail, at)
    VALUES (p_actor, 'Обработка заявки', r.id || ' · ' || next_state, p_at);

    RETURN next_state;
END $$;
