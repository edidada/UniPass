package com.test.examples.unipass.server;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Copies archived batches to an optional separate cold database and brings them back. Both
 * directions verify the live/cold SHA-256 digests, so a partial or tampered copy is refused instead
 * of being silently accepted. Privileged actions reuse the audit-retention authority rules and
 * write their own audit entry in the main database.
 */
@Service
public final class AuditColdArchiveService {
  private static final String ROW_COLUMNS =
      "id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail::text AS detail,created_at,archived_at,batch_id";
  private static final String INSERT_COLUMNS =
      "id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail,created_at,archived_at,batch_id";
  private static final String ROW_PLACEHOLDERS = "?,?,?,?,?,?,?,?,?,?::jsonb,?,?,?";

  public record Imported(int insertedArchiveRows, long rows) {}

  private record ArchiveRow(
      UUID id,
      UUID userId,
      String action,
      UUID traceId,
      UUID loginId,
      String result,
      String clientId,
      String sourceIp,
      UUID operationId,
      String detail,
      Timestamp createdAt,
      Timestamp archivedAt,
      UUID batchId) {}

  private final AuditColdStore cold;
  private final AuditArchiveService archives;
  private final AuditMaintenanceService maintenance;
  private final JdbcTemplate live;
  private final TransactionTemplate tx;
  private final AccountState accounts;
  private final AdminAuditService audit;
  private final Clock clock;

  public AuditColdArchiveService(
      AuditColdStore cold,
      AuditArchiveService archives,
      AuditMaintenanceService maintenance,
      JdbcTemplate live,
      TransactionTemplate tx,
      AccountState accounts,
      AdminAuditService audit,
      Clock clock) {
    this.cold = cold;
    this.archives = archives;
    this.maintenance = maintenance;
    this.live = live;
    this.tx = tx;
    this.accounts = accounts;
    this.audit = audit;
    this.clock = clock;
  }

  /** Copies one live archive batch to the cold database. The cold copy is verified before audit. */
  public AuditColdStore.ColdStatus export(
      IdentityPrincipal principal, UUID batchId, String sourceIp) {
    maintenance.requireStrong(principal);
    cold.requireEnabled();
    AuditArchiveService.Batch batch = archives.batch(batchId);
    if (!AuditDigest.compute(live, "audit_archive", batchId).equals(batch.digest()))
      throw new ResponseStatusException(HttpStatus.CONFLICT, "Live archive integrity check failed");
    return coldCall(
        () -> {
          AuditColdStore.ColdBatch existing = coldBatch(batchId);
          if (existing != null) {
            if (existing.rows() != batch.rows() || !existing.digest().equals(batch.digest()))
              throw new ResponseStatusException(HttpStatus.CONFLICT, "Cold batch conflict");
            if (!AuditDigest.compute(cold.ready(), "audit_cold_archive", batchId)
                .equals(batch.digest()))
              throw new ResponseStatusException(
                  HttpStatus.CONFLICT, "Cold copy integrity check failed");
            recordExport(principal, batch, sourceIp);
            return new AuditColdStore.ColdStatus(true, batch.rows(), true, existing.exportedAt());
          }
          List<ArchiveRow> rows = rows(live, "audit_archive", batchId);
          if (rows.size() != batch.rows())
            throw new ResponseStatusException(
                HttpStatus.CONFLICT, "Live archive row count mismatch");
          Instant exportedAt = clock.instant();
          JdbcTemplate target = cold.ready();
          cold.tx()
              .executeWithoutResult(
                  status -> {
                    target.update(
                        "INSERT INTO audit_cold_batch(id,cutoff,rows,digest,created_at,exported_at) VALUES (?,?,?,?,?,?)",
                        batchId,
                        Timestamp.from(batch.cutoff()),
                        batch.rows(),
                        batch.digest(),
                        Timestamp.from(batch.createdAt()),
                        Timestamp.from(exportedAt));
                    insertRows(target, "audit_cold_archive", rows);
                  });
          if (!AuditDigest.compute(cold.ready(), "audit_cold_archive", batchId)
              .equals(batch.digest())) {
            cleanupColdCopy(batchId);
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Cold copy digest mismatch");
          }
          recordExport(principal, batch, sourceIp);
          return new AuditColdStore.ColdStatus(true, batch.rows(), true, exportedAt);
        });
  }

  public AuditColdStore.ColdStatus status(IdentityPrincipal principal, UUID batchId) {
    maintenance.requireAuditor(principal);
    cold.requireEnabled();
    return coldCall(
        () -> {
          AuditColdStore.ColdBatch existing = coldBatch(batchId);
          if (existing == null) return new AuditColdStore.ColdStatus(false, 0, false, null);
          boolean intact =
              AuditDigest.compute(cold.ready(), "audit_cold_archive", batchId)
                  .equals(existing.digest());
          return new AuditColdStore.ColdStatus(
              true, existing.rows(), intact, existing.exportedAt());
        });
  }

  /**
   * Rehydrates a batch from the cold database into the live archive tables after verifying the cold
   * digest. Existing identical live rows are kept (idempotent); conflicting metadata or a digest
   * mismatch rolls the whole live transaction back. Restoring into auth_audit stays a separate
   * explicit retention operation.
   */
  public Imported importFromCold(IdentityPrincipal principal, UUID batchId, String sourceIp) {
    maintenance.requireStrong(principal);
    cold.requireEnabled();
    return coldCall(
        () -> {
          AuditColdStore.ColdBatch batch = coldBatch(batchId);
          if (batch == null)
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Cold batch unavailable");
          if (!AuditDigest.compute(cold.ready(), "audit_cold_archive", batchId)
              .equals(batch.digest()))
            throw new ResponseStatusException(
                HttpStatus.CONFLICT, "Cold copy integrity check failed");
          List<ArchiveRow> rows = rows(cold.ready(), "audit_cold_archive", batchId);
          if (rows.size() != batch.rows())
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Cold batch row count mismatch");
          return tx.execute(
              status -> {
                accounts.lockAndRequire(principal);
                archives.serializeArchiveTransaction();
                AuditArchiveService.Batch liveBatch = optionalBatch(batchId);
                if (liveBatch != null
                    && (liveBatch.rows() != batch.rows()
                        || !liveBatch.digest().equals(batch.digest())))
                  throw new ResponseStatusException(HttpStatus.CONFLICT, "Live batch conflict");
                Set<YearMonth> months = new TreeSet<>();
                for (ArchiveRow row : rows)
                  months.add(YearMonth.from(row.createdAt().toInstant().atZone(ZoneOffset.UTC)));
                for (YearMonth month : months) archives.ensureMonthPartition(month);
                if (liveBatch == null)
                  live.update(
                      "INSERT INTO audit_archive_batch(id,cutoff,rows,digest,created_at) VALUES (?,?,?,?,?)",
                      batchId,
                      Timestamp.from(batch.cutoff()),
                      batch.rows(),
                      batch.digest(),
                      Timestamp.from(batch.createdAt()));
                long before =
                    live.queryForObject(
                        "SELECT count(*) FROM audit_archive WHERE batch_id=?", Long.class, batchId);
                insertRows(live, "audit_archive", rows);
                long after =
                    live.queryForObject(
                        "SELECT count(*) FROM audit_archive WHERE batch_id=?", Long.class, batchId);
                if (!AuditDigest.compute(live, "audit_archive", batchId).equals(batch.digest()))
                  throw new ResponseStatusException(
                      HttpStatus.CONFLICT, "Imported archive integrity check failed");
                audit.record(
                    "AUDIT_COLD_IMPORTED",
                    "SUCCESS",
                    principal.getUserId(),
                    null,
                    principal.getLoginId(),
                    null,
                    batchId,
                    Map.of(
                        "batch_id", batchId.toString(),
                        "rows", Long.toString(batch.rows())),
                    sourceIp);
                return new Imported((int) (after - before), batch.rows());
              });
        });
  }

  private void recordExport(
      IdentityPrincipal principal, AuditArchiveService.Batch batch, String sourceIp) {
    tx.executeWithoutResult(
        status -> {
          accounts.lockAndRequire(principal);
          audit.record(
              "AUDIT_COLD_EXPORTED",
              "SUCCESS",
              principal.getUserId(),
              null,
              principal.getLoginId(),
              null,
              batch.id(),
              Map.of(
                  "batch_id", batch.id().toString(),
                  "rows", Long.toString(batch.rows())),
              sourceIp);
        });
  }

  private void cleanupColdCopy(UUID batchId) {
    try {
      cold.tx()
          .executeWithoutResult(
              status -> {
                cold.jdbc().update("DELETE FROM audit_cold_archive WHERE batch_id=?", batchId);
                cold.jdbc().update("DELETE FROM audit_cold_batch WHERE id=?", batchId);
              });
    } catch (RuntimeException ignored) {
      // Best effort: status still reports intact=false and export refuses to reuse the copy.
    }
  }

  private AuditColdStore.ColdBatch coldBatch(UUID batchId) {
    List<AuditColdStore.ColdBatch> rows =
        cold.ready()
            .query(
                "SELECT id,cutoff,rows,digest,created_at,exported_at FROM audit_cold_batch WHERE id=?",
                (r, n) ->
                    new AuditColdStore.ColdBatch(
                        r.getObject("id", UUID.class),
                        r.getTimestamp("cutoff").toInstant(),
                        r.getLong("rows"),
                        r.getString("digest"),
                        r.getTimestamp("created_at").toInstant(),
                        r.getTimestamp("exported_at").toInstant()),
                batchId);
    return rows.isEmpty() ? null : rows.get(0);
  }

  private AuditArchiveService.Batch optionalBatch(UUID batchId) {
    List<AuditArchiveService.Batch> rows =
        live.query(
            "SELECT id,cutoff,rows,digest,created_at FROM audit_archive_batch WHERE id=?",
            (r, n) ->
                new AuditArchiveService.Batch(
                    r.getObject("id", UUID.class),
                    r.getTimestamp("cutoff").toInstant(),
                    r.getLong("rows"),
                    r.getString("digest"),
                    r.getTimestamp("created_at").toInstant()),
            batchId);
    return rows.isEmpty() ? null : rows.get(0);
  }

  private static List<ArchiveRow> rows(JdbcTemplate jdbc, String table, UUID batchId) {
    return jdbc.query(
        "SELECT " + ROW_COLUMNS + " FROM " + table + " WHERE batch_id=? ORDER BY created_at, id",
        (r, n) -> map(r),
        batchId);
  }

  private static void insertRows(JdbcTemplate jdbc, String table, List<ArchiveRow> rows) {
    String suffix = table.equals("audit_archive") ? " ON CONFLICT DO NOTHING" : "";
    List<ArchiveRow> copy = new ArrayList<>(rows);
    jdbc.batchUpdate(
        "INSERT INTO "
            + table
            + " ("
            + INSERT_COLUMNS
            + ") VALUES ("
            + ROW_PLACEHOLDERS
            + ")"
            + suffix,
        copy,
        200,
        (ps, row) -> bind(ps, row));
  }

  private static ArchiveRow map(ResultSet r) throws SQLException {
    return new ArchiveRow(
        r.getObject("id", UUID.class),
        r.getObject("user_id", UUID.class),
        r.getString("action"),
        r.getObject("trace_id", UUID.class),
        r.getObject("login_id", UUID.class),
        r.getString("result"),
        r.getString("client_id"),
        r.getString("source_ip"),
        r.getObject("operation_id", UUID.class),
        r.getString("detail"),
        r.getTimestamp("created_at"),
        r.getTimestamp("archived_at"),
        r.getObject("batch_id", UUID.class));
  }

  private static void bind(PreparedStatement ps, ArchiveRow row) throws SQLException {
    ps.setObject(1, row.id());
    ps.setObject(2, row.userId());
    ps.setString(3, row.action());
    ps.setObject(4, row.traceId());
    ps.setObject(5, row.loginId());
    ps.setString(6, row.result());
    ps.setString(7, row.clientId());
    ps.setString(8, row.sourceIp());
    ps.setObject(9, row.operationId());
    ps.setString(10, row.detail());
    ps.setTimestamp(11, row.createdAt());
    ps.setTimestamp(12, row.archivedAt());
    ps.setObject(13, row.batchId());
  }

  private static final org.slf4j.Logger LOG =
      org.slf4j.LoggerFactory.getLogger(AuditColdArchiveService.class);

  private static <T> T coldCall(java.util.function.Supplier<T> action) {
    try {
      return action.get();
    } catch (ResponseStatusException rejected) {
      throw rejected;
    } catch (RuntimeException unavailable) {
      LOG.warn("Cold audit store unavailable ({})", unavailable.getClass().getSimpleName());
      throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Cold store unavailable");
    }
  }
}
