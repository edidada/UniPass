package com.test.examples.unipass.server;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Moves audit rows older than the retention cutoff into audit_archive and keeps a per-batch SHA-256
 * digest so a restore can prove integrity first. Rows are moved (not deleted), and a restore is
 * idempotent.
 *
 * <p>audit_archive is range-partitioned per UTC month (V21). Every archival transaction first takes
 * a transaction-scoped advisory lock so manual archives and scheduled workers never interleave,
 * then lazily creates only the month partitions that actually hold candidates in that batch.
 */
@Service
public final class AuditArchiveService {
  private static final DateTimeFormatter UTC_BOUND =
      DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'+00:00'").withZone(ZoneOffset.UTC);

  public record Batch(UUID id, Instant cutoff, long rows, String digest, Instant createdAt) {}

  public record Verification(UUID id, long rows, boolean intact) {}

  private final JdbcTemplate jdbc;
  private final TransactionTemplate tx;
  private final Clock clock;

  public AuditArchiveService(JdbcTemplate jdbc, TransactionTemplate tx, Clock clock) {
    this.jdbc = jdbc;
    this.tx = tx;
    this.clock = clock;
  }

  /** Moves at most maxRows rows older than cutoff. Returns null when nothing matched. */
  public Batch archive(Instant cutoff, int maxRows) {
    if (cutoff == null)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Retention cutoff required");
    if (maxRows < 1 || maxRows > 10_000)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Batch size out of range");
    return tx.execute(
        status -> {
          serializeArchiveTransaction();
          ensureMonthPartitions(cutoff, maxRows);
          UUID batchId = UUID.randomUUID();
          Timestamp at = Timestamp.from(clock.instant());
          int moved =
              jdbc.update(
                  """
                    WITH candidates AS (
                        SELECT id FROM auth_audit WHERE created_at < ? ORDER BY created_at, id LIMIT ?
                    ), moved AS (
                        DELETE FROM auth_audit a USING candidates c WHERE a.id=c.id RETURNING a.*
                    )
                    INSERT INTO audit_archive(id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail,created_at,archived_at,batch_id)
                    SELECT id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail,created_at,?,? FROM moved
                    """,
                  Timestamp.from(cutoff),
                  maxRows,
                  at,
                  batchId);
          if (moved == 0) return null;
          String digest = digest(batchId);
          jdbc.update(
              "INSERT INTO audit_archive_batch(id,cutoff,rows,digest,created_at) VALUES (?,?,?,?,?)",
              batchId,
              Timestamp.from(cutoff),
              moved,
              digest,
              at);
          return new Batch(batchId, cutoff, moved, digest, at.toInstant());
        });
  }

  /**
   * One transaction-scoped advisory lock serializes every archival transaction (scheduled or
   * manual) across instances; it is released on commit or rollback, so it never spans batches.
   */
  private void serializeArchiveTransaction() {
    jdbc.queryForList(
        "SELECT pg_advisory_xact_lock(hashtextextended('unipass.audit.archive-write', 131))");
  }

  /**
   * Creates one partition per UTC month that actually holds candidates of this batch. Empty months
   * never produce DDL, so a long retention window does not flood the catalog with partitions.
   */
  private void ensureMonthPartitions(Instant cutoff, int maxRows) {
    List<String> months =
        jdbc.query(
            """
            SELECT DISTINCT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM') AS month
            FROM (SELECT created_at FROM auth_audit WHERE created_at < ? ORDER BY created_at, id LIMIT ?) candidates
            """,
            (r, n) -> r.getString("month"),
            Timestamp.from(cutoff),
            maxRows);
    for (String month : months) createMonthPartition(YearMonth.parse(month));
  }

  private void createMonthPartition(YearMonth month) {
    String name = String.format("audit_archive_y%04dm%02d", month.getYear(), month.getMonthValue());
    Instant start = month.atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant();
    Instant end = month.plusMonths(1).atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant();
    // Bounds are inlined literals: PostgreSQL rejects parameters in DDL. The month name is
    // generated from YearMonth, so the identifier contains digits only.
    jdbc.update(
        "CREATE TABLE IF NOT EXISTS "
            + name
            + " PARTITION OF audit_archive FOR VALUES FROM ('"
            + UTC_BOUND.format(start)
            + "') TO ('"
            + UTC_BOUND.format(end)
            + "')");
  }

  public List<Batch> batches(int limit) {
    if (limit < 1 || limit > 100)
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Page size out of range");
    return jdbc.query(
        "SELECT id,cutoff,rows,digest,created_at FROM audit_archive_batch ORDER BY created_at DESC, id DESC LIMIT ?",
        (r, n) ->
            new Batch(
                r.getObject("id", UUID.class),
                r.getTimestamp("cutoff").toInstant(),
                r.getLong("rows"),
                r.getString("digest"),
                r.getTimestamp("created_at").toInstant()),
        limit);
  }

  /** Recomputes the digest from the stored rows; a mismatch means the archive was altered. */
  public Verification verify(UUID batchId) {
    Batch batch = batch(batchId);
    String current = digest(batchId);
    return new Verification(batchId, batch.rows(), current.equals(batch.digest()));
  }

  /** Restores an intact batch into auth_audit; already-present rows are skipped (idempotent). */
  public int restore(UUID batchId) {
    Batch batch = batch(batchId);
    return tx.execute(
        status -> {
          // Restores share the archival transaction lock so a concurrent restore or archive never
          // races the existence check or partition DDL below.
          serializeArchiveTransaction();
          if (!digest(batchId).equals(batch.digest()))
            throw new ResponseStatusException(
                HttpStatus.CONFLICT, "Archive integrity check failed");
          return jdbc.update(
              """
              INSERT INTO auth_audit(id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail,created_at)
              SELECT a.id,a.user_id,a.action,a.trace_id,a.login_id,a.result,a.client_id,a.source_ip,a.operation_id,a.detail,a.created_at
              FROM audit_archive a
              WHERE a.batch_id=?
                AND NOT EXISTS (SELECT 1 FROM auth_audit l WHERE l.id=a.id)
              ORDER BY a.created_at, a.id
              """,
              batchId);
        });
  }

  private Batch batch(UUID batchId) {
    List<Batch> rows =
        jdbc.query(
            "SELECT id,cutoff,rows,digest,created_at FROM audit_archive_batch WHERE id=?",
            (r, n) ->
                new Batch(
                    r.getObject("id", UUID.class),
                    r.getTimestamp("cutoff").toInstant(),
                    r.getLong("rows"),
                    r.getString("digest"),
                    r.getTimestamp("created_at").toInstant()),
            batchId);
    if (rows.isEmpty())
      throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Archive batch unavailable");
    return rows.get(0);
  }

  private String digest(UUID batchId) {
    MessageDigest sha;
    try {
      sha = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException impossible) {
      throw new IllegalStateException(impossible);
    }
    jdbc.query(
        """
                SELECT id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail::text AS detail,created_at
                FROM audit_archive WHERE batch_id=? ORDER BY created_at, id
                """,
        r -> {
          String line =
              String.join(
                  "\u001f",
                  r.getString("id"),
                  String.valueOf(r.getObject("user_id", UUID.class)),
                  r.getString("action"),
                  r.getString("trace_id"),
                  String.valueOf(r.getObject("login_id", UUID.class)),
                  r.getString("result"),
                  String.valueOf(r.getString("client_id")),
                  String.valueOf(r.getString("source_ip")),
                  String.valueOf(r.getObject("operation_id", UUID.class)),
                  r.getString("detail"),
                  r.getTimestamp("created_at").toInstant().toString());
          sha.update(line.getBytes(StandardCharsets.UTF_8));
          sha.update((byte) '\n');
        },
        batchId);
    StringBuilder hex = new StringBuilder(64);
    for (byte value : sha.digest()) hex.append(String.format("%02x", value));
    return hex.toString();
  }
}
