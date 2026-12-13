DO $$
DECLARE
    definition text := pg_get_functiondef('process_request(bigint,text,bigint,timestamptz,text,text,date)'::regprocedure);
BEGIN
    EXECUTE replace(definition, 'офицера PKI/RA', 'оператора УЦ');
END $$;
