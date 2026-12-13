CREATE TABLE crl_generation (singleton boolean PRIMARY KEY CHECK (singleton), version bigint NOT NULL);
INSERT INTO crl_generation VALUES (true,0);
CREATE FUNCTION invalidate_crl() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog AS $$
BEGIN
    UPDATE public.crl_generation SET version=version+1;
    RETURN NULL;
END $$;
CREATE TRIGGER invalidate_crl AFTER INSERT OR DELETE OR UPDATE OF revoked_at,revoked_reason,serial,pem,ca_id
ON certificates FOR EACH STATEMENT EXECUTE FUNCTION invalidate_crl();
