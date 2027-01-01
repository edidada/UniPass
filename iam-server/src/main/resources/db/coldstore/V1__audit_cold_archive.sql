-- Cold-store schema (separate database). Applied lazily by AuditColdStore with Flyway
-- location classpath:db/coldstore and history table audit_cold_schema_history.
CREATE TABLE audit_cold_archive (
 id uuid NOT NULL,
 user_id uuid,
 action varchar(64) NOT NULL,
 trace_id uuid NOT NULL,
 login_id uuid,
 result varchar(24) NOT NULL,
 client_id varchar(100),
 source_ip varchar(64),
 operation_id uuid,
 detail jsonb NOT NULL,
 created_at timestamptz NOT NULL,
 archived_at timestamptz NOT NULL,
 batch_id uuid NOT NULL,
 exported_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (id, created_at)
);
CREATE INDEX audit_cold_archive_batch ON audit_cold_archive(batch_id);
CREATE INDEX audit_cold_archive_time ON audit_cold_archive(created_at);
CREATE TABLE audit_cold_batch (
 id uuid PRIMARY KEY,
 cutoff timestamptz NOT NULL,
 rows bigint NOT NULL CHECK (rows > 0),
 digest char(64) NOT NULL,
 created_at timestamptz NOT NULL,
 exported_at timestamptz NOT NULL DEFAULT now()
);
