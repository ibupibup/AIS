ALTER TABLE authorities ADD COLUMN configured boolean NOT NULL DEFAULT true;
DO $$
DECLARE internal_id bigint;
BEGIN
 SELECT min(id) INTO internal_id FROM authorities WHERE remote_fingerprint IS NULL;
 IF internal_id IS NULL THEN
   INSERT INTO authorities(code,name) VALUES ('INTERNAL','Внутренний УЦ');
 ELSE
   UPDATE requests SET ca_id=internal_id WHERE ca_id IN
     (SELECT id FROM authorities WHERE remote_fingerprint IS NULL AND id<>internal_id);
   UPDATE certificates SET ca_id=internal_id WHERE ca_id IN
     (SELECT id FROM authorities WHERE remote_fingerprint IS NULL AND id<>internal_id);
   DELETE FROM authorities WHERE remote_fingerprint IS NULL AND id<>internal_id;
   UPDATE authorities SET name='Внутренний УЦ' WHERE id=internal_id AND code='NORTH' AND name='Северный УЦ';
 END IF;
END $$;
CREATE UNIQUE INDEX one_internal_authority ON authorities ((1)) WHERE remote_fingerprint IS NULL;
