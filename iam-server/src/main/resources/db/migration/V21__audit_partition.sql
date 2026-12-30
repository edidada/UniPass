-- V21: UTC-month range partitioning for the audit archive (T8 audit governance).
-- Existing archived rows are moved into month partitions created here; later
-- months are created lazily by AuditArchiveService inside the archival
-- transaction. All bounds use fixed UTC offsets, independent of session time zone.
ALTER TABLE audit_archive RENAME TO audit_archive_legacy;

CREATE TABLE audit_archive (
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
 archived_at timestamptz NOT NULL DEFAULT now(),
 batch_id uuid NOT NULL
) PARTITION BY RANGE (created_at);

DO $$
DECLARE
    oldest timestamptz;
    newest timestamptz;
    month_start timestamp;
    month_end timestamp;
    part_name text;
    lo text;
    hi text;
BEGIN
    SELECT min(created_at), max(created_at) INTO oldest, newest FROM audit_archive_legacy;
    IF oldest IS NOT NULL THEN
        month_start := date_trunc('month', oldest AT TIME ZONE 'UTC');
        WHILE month_start <= (newest AT TIME ZONE 'UTC') LOOP
            month_end := month_start + interval '1 month';
            part_name := to_char(month_start, '"audit_archive_y"YYYY"m"MM');
            lo := to_char(month_start, 'YYYY-MM-DD"T"HH24:MI:SS') || '+00:00';
            hi := to_char(month_end, 'YYYY-MM-DD"T"HH24:MI:SS') || '+00:00';
            EXECUTE format(
                'CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_archive FOR VALUES FROM (%L) TO (%L)',
                part_name, lo, hi);
            month_start := month_end;
        END LOOP;
        INSERT INTO audit_archive (id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail,created_at,archived_at,batch_id)
            SELECT id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail,created_at,archived_at,batch_id
            FROM audit_archive_legacy;
    END IF;
END
$$;

DROP TABLE audit_archive_legacy;

CREATE INDEX audit_archive_time ON audit_archive(created_at);
CREATE INDEX audit_archive_batch_index ON audit_archive(batch_id);
ALTER TABLE audit_archive ADD CONSTRAINT audit_archive_identity UNIQUE (id, created_at);
