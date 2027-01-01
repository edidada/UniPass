-- Rollback script: V21 partitioned audit_archive -> V20 plain table.
-- Run against the main database after stopping writers (archival paused) and
-- before starting the previous application version. Re-applying V21 via Flyway
-- after this script is supported and re-partitions the restored rows.
BEGIN;

ALTER TABLE audit_archive RENAME TO audit_archive_partitioned;

CREATE TABLE audit_archive (
 id uuid NOT NULL PRIMARY KEY,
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
 archived_at timestamptz NOT NULL DEFAULT now(),
 batch_id uuid NOT NULL
);

INSERT INTO audit_archive (id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail,created_at,archived_at,batch_id)
    SELECT id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail,created_at,archived_at,batch_id
    FROM audit_archive_partitioned;

DROP TABLE audit_archive_partitioned;

CREATE INDEX audit_archive_time ON audit_archive(created_at);
CREATE INDEX audit_archive_batch_index ON audit_archive(batch_id);

DELETE FROM flyway_schema_history WHERE version = '21';

COMMIT;
