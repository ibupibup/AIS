DROP FUNCTION IF EXISTS process_request(bigint,text,bigint,timestamptz);
CREATE TABLE installation_ca(singleton boolean PRIMARY KEY CHECK(singleton), fingerprint text NOT NULL);
ALTER TABLE certificates ADD COLUMN pem text, ADD COLUMN revoked_at timestamptz, ADD COLUMN revoked_reason text;
ALTER TABLE certificates ADD CONSTRAINT revocation_reason_set CHECK ((revoked_at IS NULL)=(revoked_reason IS NULL));
CREATE UNIQUE INDEX ca_serial ON certificates(serial) WHERE pem IS NOT NULL;
UPDATE certificates c SET revoked_at=e.at,revoked_reason=r.reason FROM certificate_events e JOIN requests r ON r.id=e.request_id WHERE c.id=e.certificate_id AND e.kind='revoke';
ALTER TABLE certificate_events DROP CONSTRAINT certificate_events_request_id_key;
ALTER TABLE certificate_events ADD UNIQUE(request_id,kind);
CREATE OR REPLACE FUNCTION process_request(p_id bigint,p_action text,p_actor bigint,p_at timestamptz,p_pem text,p_serial text,p_until date) RETURNS text LANGUAGE plpgsql AS $$
DECLARE r requests%rowtype; c certificates%rowtype; dest bigint; next_state text;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM users WHERE id=p_actor AND active AND role='ra_officer') THEN RAISE EXCEPTION 'Требуются права офицера PKI/RA' USING ERRCODE='42501'; END IF;
 SELECT * INTO STRICT r FROM requests WHERE id=p_id FOR UPDATE;
 IF p_action IN ('approve','reject','execute') AND r.created_by=p_actor THEN
   RAISE EXCEPTION 'Создатель не может обработать свою заявку' USING ERRCODE='42501';
 END IF;
 IF p_action='execute' AND r.approved_by=p_actor THEN
   RAISE EXCEPTION 'Исполнение требует второго офицера PKI/RA' USING ERRCODE='42501';
 END IF;
 IF p_action='approve' AND r.state='new' THEN next_state:='approved';
 ELSIF p_action='reject' AND r.state='new' THEN next_state:='rejected';
 ELSIF p_action='execute' AND r.state='approved' THEN
   IF r.target_id IS NOT NULL THEN
     SELECT * INTO STRICT c FROM certificates WHERE id=r.target_id FOR UPDATE;
     IF c.ca_id<>r.ca_id OR (SELECT owner_id FROM keys WHERE id=c.key_id)<>(SELECT owner_id FROM keys WHERE id=r.key_id) THEN RAISE EXCEPTION 'Исходный сертификат не соответствует заявке'; END IF;
   END IF;
   IF r.kind='revoke' THEN
     IF c.key_id<>r.key_id OR EXISTS(SELECT 1 FROM certificate_events WHERE certificate_id=c.id AND kind='revoke') THEN RAISE EXCEPTION 'Отзыв невозможен'; END IF;
     IF NOT EXISTS(SELECT 1 FROM certificate_events WHERE certificate_id=c.id AND kind='issue' AND at<=p_at) THEN RAISE EXCEPTION 'Отзыв должен следовать за выпуском'; END IF;
     UPDATE certificates SET revoked_at=p_at,revoked_reason=r.reason WHERE id=c.id;
     dest:=c.id;
   ELSE
     IF EXISTS(SELECT 1 FROM keys WHERE id=r.key_id AND expires_on<p_at::date) THEN
       RAISE EXCEPTION 'ключ истёк' USING ERRCODE='P0400';
     END IF;
     PERFORM id FROM authorities WHERE id=r.ca_id AND active FOR SHARE;
     IF NOT FOUND THEN RAISE EXCEPTION 'УЦ отключён для выпуска'; END IF;
     IF p_pem IS NULL OR p_serial IS NULL OR p_until IS NULL THEN RAISE EXCEPTION 'Требуется подписанный сертификат'; END IF;
     IF r.kind='renew' THEN
       IF EXISTS(SELECT 1 FROM certificate_events WHERE certificate_id=c.id AND kind='revoke') THEN RAISE EXCEPTION 'Исходный сертификат уже отозван'; END IF;
       UPDATE certificates SET revoked_at=p_at,revoked_reason='superseded' WHERE id=c.id;
       INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(c.id,'revoke',r.id,p_at);
     END IF;
     INSERT INTO certificates(serial,ca_id,key_id,request_id,valid_from,valid_until,pem)
       VALUES(p_serial,r.ca_id,r.key_id,r.id,p_at::date,p_until,convert_from(decode(p_pem,'base64'),'UTF8')) RETURNING id INTO dest;
   END IF;
   INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(dest,CASE WHEN r.kind='revoke' THEN 'revoke' ELSE 'issue' END,r.id,p_at);
   next_state:='done';
 ELSE RAISE EXCEPTION 'Переход недоступен для текущего статуса заявки'; END IF;
 UPDATE requests SET state=next_state,
   approved_by=CASE WHEN p_action='approve' THEN p_actor ELSE approved_by END,
   executed_by=CASE WHEN p_action='execute' THEN p_actor ELSE executed_by END WHERE id=r.id;
 INSERT INTO request_events(request_id,state,actor_id,at) VALUES(r.id,next_state,p_actor,p_at);
 INSERT INTO audit(actor_id,action,detail,at) VALUES(p_actor,'Обработка заявки',r.id||' · '||next_state,p_at);
 RETURN next_state;
END $$;

INSERT INTO schema_migrations VALUES ('008_internal_ca.sql') ON CONFLICT DO NOTHING;
