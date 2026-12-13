ALTER TABLE authorities ADD COLUMN remote_fingerprint text UNIQUE CHECK(remote_fingerprint ~ '^[0-9a-f]{64}$');
ALTER TABLE requests ADD COLUMN operation_uuid uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE;
CREATE FUNCTION protect_issuer_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.remote_fingerprint IS DISTINCT FROM OLD.remote_fingerprint AND
    (OLD.remote_fingerprint IS NOT NULL OR EXISTS (SELECT 1 FROM requests WHERE ca_id=OLD.id)) THEN
    RAISE EXCEPTION 'Create a new authority to change issuer';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER issuer_binding BEFORE UPDATE OF remote_fingerprint ON authorities FOR EACH ROW EXECUTE FUNCTION protect_issuer_binding();
