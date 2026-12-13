DO $migration$
BEGIN
    CREATE TABLE IF NOT EXISTS request_event_reads (
        user_id bigint REFERENCES users(id),
        event_id bigint REFERENCES request_events(id),
        read_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY(user_id, event_id)
    );
    INSERT INTO algorithms(name)
    VALUES ('RSA 2048'), ('RSA 4096'), ('ECDSA P-384'), ('ECDSA P-521')
    ON CONFLICT DO NOTHING;
END
$migration$;
