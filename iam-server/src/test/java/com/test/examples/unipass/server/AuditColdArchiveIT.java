package com.test.examples.unipass.server;

import static org.junit.jupiter.api.Assertions.*;

import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.*;
import org.mockito.Mockito;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AuditColdArchiveIT {
  private static final UUID OPERATOR = new UUID(0, 1);
  private static final UUID AUDITOR = new UUID(0, 2);
  private static final UUID NON_ADMIN = new UUID(0, 3);
  private static final Instant NOW = Instant.parse("2026-10-24T00:00:00Z");
  private EmbeddedPostgres pg;
  private JdbcTemplate jdbc;
  private JdbcTemplate coldAdmin;
  private TransactionTemplate tx;
  private AuditArchiveService archives;
  private AuditMaintenanceService maintenance;
  private AuditColdArchiveService cold;
  private AuditColdStore store;
  private String coldUrl;
  private AccountState accounts;
  private MfaService mfa;
  private AdminAuditService audit;

  @BeforeAll
  void start() throws Exception {
    System.setProperty(
        "ot.epg.working-dir",
        Files.createDirectories(Path.of("target", "audit-cold", "postgres"))
            .toAbsolutePath()
            .toString());
    pg =
        EmbeddedPostgres.builder()
            .setPort(0)
            .setServerConfig("listen_addresses", "127.0.0.1")
            .start();
    jdbc = new JdbcTemplate(pg.getPostgresDatabase());
    jdbc.execute("CREATE DATABASE audit_cold");
    coldUrl = pg.getJdbcUrl("postgres", "audit_cold");
    coldAdmin = new JdbcTemplate(new DriverManagerDataSource(coldUrl, "postgres", "postgres"));
    tx = new TransactionTemplate(new DataSourceTransactionManager(jdbc.getDataSource()));
    tx.setTimeout(10);
    Clock clock = Clock.fixed(NOW, ZoneId.of("UTC"));
    archives = new AuditArchiveService(jdbc, tx, clock);
    accounts = Mockito.mock(AccountState.class);
    mfa = Mockito.mock(MfaService.class);
    Mockito.when(mfa.recent(Mockito.any())).thenReturn(true);
    Mockito.when(accounts.roles(OPERATOR)).thenReturn(List.of("ROLE_SYSTEM_ADMIN"));
    Mockito.when(accounts.roles(AUDITOR)).thenReturn(List.of("ROLE_ADMIN_AUDIT"));
    Mockito.when(accounts.roles(NON_ADMIN)).thenReturn(List.of("ROLE_USER"));
    audit = new AdminAuditService(jdbc, clock);
    maintenance = new AuditMaintenanceService(archives, tx, accounts, mfa, audit, clock);
  }

  @BeforeEach
  void seed() {
    Flyway.configure().dataSource(jdbc.getDataSource()).cleanDisabled(false).load().clean();
    Flyway.configure().dataSource(jdbc.getDataSource()).load().migrate();
    jdbc.update("INSERT INTO import_source(source_id,cursor_value) VALUES ('cold-test','1')");
    for (UUID id : List.of(OPERATOR, AUDITOR, NON_ADMIN))
      jdbc.update(
          """
          INSERT INTO iam_user(id,employee_no,directory_id,directory_type,ldap_dn,display_name,status,source_id,source_version,auth_epoch)
          VALUES (?,?,?,'OPENLDAP','uid=x','Test','ACTIVE','cold-test',1,5)
          """,
          id,
          "cold-" + id.toString().substring(24),
          UUID.randomUUID());
    coldAdmin.execute("DROP SCHEMA public CASCADE");
    coldAdmin.execute("CREATE SCHEMA public");
    store = new AuditColdStore(coldUrl, "postgres", "postgres");
    cold =
        new AuditColdArchiveService(
            store,
            archives,
            maintenance,
            jdbc,
            tx,
            accounts,
            audit,
            Clock.fixed(NOW, ZoneId.of("UTC")));
  }

  private IdentityPrincipal principal(UUID user, List<String> roles) {
    return new IdentityPrincipal(
        user, 5, NOW, roles, NOW, IdentityPrincipal.Method.PASSWORD, NOW, UUID.randomUUID());
  }

  private IdentityPrincipal operator() {
    return principal(OPERATOR, List.of("ROLE_SYSTEM_ADMIN"));
  }

  private UUID auditRow(String action, Instant at) {
    UUID id = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO auth_audit(id,action,trace_id,detail,created_at) VALUES (?,?,?,'{}'::jsonb,?)",
        id,
        action,
        UUID.randomUUID(),
        Timestamp.from(at));
    return id;
  }

  private AuditArchiveService.Batch archiveTwo() {
    auditRow("ROLE_GRANTED", Instant.parse("2025-09-15T10:00:00Z"));
    auditRow("ROLE_REVOKED", Instant.parse("2026-04-02T10:00:00Z"));
    return maintenance.archive(operator(), NOW.minus(Duration.ofDays(180)), 100, null);
  }

  private ResponseStatusException rejected(Runnable call) {
    try {
      call.run();
      throw new AssertionError("Expected rejection");
    } catch (ResponseStatusException e) {
      return e;
    }
  }

  private int coldRows() {
    return coldAdmin.queryForObject("SELECT count(*) FROM audit_cold_archive", Integer.class);
  }

  @Test
  void exportCopiesBatchAndVerifiesDigestAcrossDatabases() {
    var batch = archiveTwo();
    assertNotNull(batch);
    var exported = cold.export(operator(), batch.id(), "203.0.113.5");
    assertTrue(exported.exported());
    assertTrue(exported.intact());
    assertEquals(2, exported.rows());
    assertEquals(2, coldRows());
    assertEquals(
        batch.digest(),
        coldAdmin.queryForObject(
            "SELECT digest FROM audit_cold_batch WHERE id=?", String.class, batch.id()));
    assertEquals(batch.digest(), AuditDigest.compute(coldAdmin, "audit_cold_archive", batch.id()));
    var auditor = principal(AUDITOR, List.of("ROLE_ADMIN_AUDIT"));
    var status = cold.status(auditor, batch.id());
    assertTrue(status.exported());
    assertTrue(status.intact());
    assertEquals(2, status.rows());
    assertEquals(
        1,
        jdbc.queryForObject(
            "SELECT count(*) FROM auth_audit WHERE action='AUDIT_COLD_EXPORTED' AND detail->>'batch_id'=? AND source_ip='203.0.113.5'",
            Integer.class,
            batch.id().toString()));
    // A repeated export is idempotent and keeps a single cold copy.
    var again = cold.export(operator(), batch.id(), null);
    assertTrue(again.exported());
    assertEquals(2, coldRows());
    // A tampered cold row is reported and blocks any further reuse of the copy.
    coldAdmin.update(
        "UPDATE audit_cold_archive SET detail='{\"role\":\"X\"}'::jsonb WHERE id=(SELECT id FROM audit_cold_archive ORDER BY id LIMIT 1)");
    assertFalse(cold.status(auditor, batch.id()).intact());
    assertEquals(
        409, rejected(() -> cold.export(operator(), batch.id(), null)).getStatusCode().value());
  }

  @Test
  void exportRefusesTamperedLiveArchiveAndDisabledStore() {
    var batch = archiveTwo();
    assertNotNull(batch);
    jdbc.update(
        "UPDATE audit_archive SET detail='{\"role\":\"X\"}'::jsonb WHERE id=(SELECT id FROM audit_archive ORDER BY id LIMIT 1)");
    assertEquals(
        409, rejected(() -> cold.export(operator(), batch.id(), null)).getStatusCode().value());
    assertEquals(
        0,
        coldAdmin.queryForObject(
            "SELECT count(*) FROM pg_class WHERE relname='audit_cold_batch'", Integer.class));
    var disabled =
        new AuditColdArchiveService(
            new AuditColdStore("", "", ""),
            archives,
            maintenance,
            jdbc,
            tx,
            accounts,
            audit,
            Clock.systemUTC());
    assertEquals(
        503, rejected(() -> disabled.export(operator(), batch.id(), null)).getStatusCode().value());
    assertEquals(
        503,
        rejected(() -> disabled.status(principal(AUDITOR, List.of("ROLE_ADMIN_AUDIT")), batch.id()))
            .getStatusCode()
            .value());
    assertEquals(
        403,
        rejected(() -> cold.export(principal(NON_ADMIN, List.of("ROLE_USER")), batch.id(), null))
            .getStatusCode()
            .value());
    assertEquals(
        404, rejected(() -> cold.export(operator(), new UUID(9, 9), null)).getStatusCode().value());
  }

  @Test
  void importRestoresLiveArchiveAfterPurgeAndRestoreIntoAuthAudit() {
    UUID first = auditRow("ROLE_GRANTED", Instant.parse("2025-09-15T10:00:00Z"));
    UUID second = auditRow("ROLE_REVOKED", Instant.parse("2026-04-02T10:00:00Z"));
    var batch = maintenance.archive(operator(), NOW.minus(Duration.ofDays(180)), 100, null);
    assertNotNull(batch);
    cold.export(operator(), batch.id(), null);
    // Simulate a live archive purge: partitions remain, rows and batch metadata are gone.
    jdbc.update("DELETE FROM audit_archive WHERE batch_id=?", batch.id());
    jdbc.update("DELETE FROM audit_archive_batch WHERE id=?", batch.id());
    assertEquals(0, archivedCount());
    var imported = cold.importFromCold(operator(), batch.id(), "198.51.100.7");
    assertEquals(2, imported.insertedArchiveRows());
    assertEquals(2, imported.rows());
    assertEquals(2, archivedCount());
    assertTrue(archives.verify(batch.id()).intact());
    var repeat = cold.importFromCold(operator(), batch.id(), null);
    assertEquals(0, repeat.insertedArchiveRows());
    assertEquals(
        2,
        jdbc.queryForObject(
            "SELECT count(*) FROM auth_audit WHERE action='AUDIT_COLD_IMPORTED'", Integer.class));
    assertEquals(2, maintenance.restore(operator(), batch.id(), null));
    assertNotNull(jdbc.queryForObject("SELECT id FROM auth_audit WHERE id=?", UUID.class, first));
    assertNotNull(jdbc.queryForObject("SELECT id FROM auth_audit WHERE id=?", UUID.class, second));
  }

  @Test
  void importRefusesTamperedColdCopyAndConflictingLiveRows() {
    var batch = archiveTwo();
    assertNotNull(batch);
    cold.export(operator(), batch.id(), null);
    // Tampered cold rows are rejected before touching the live archive.
    coldAdmin.update(
        "UPDATE audit_cold_archive SET detail='{\"role\":\"X\"}'::jsonb WHERE id=(SELECT id FROM audit_cold_archive ORDER BY id LIMIT 1)");
    assertEquals(
        409,
        rejected(() -> cold.importFromCold(operator(), batch.id(), null)).getStatusCode().value());
    // Restore the cold copy, then a conflicting live batch metadata row is rejected as well.
    coldAdmin.update("UPDATE audit_cold_archive SET detail='{}'::jsonb");
    assertTrue(cold.status(principal(AUDITOR, List.of("ROLE_ADMIN_AUDIT")), batch.id()).intact());
    jdbc.update("DELETE FROM audit_archive WHERE batch_id=?", batch.id());
    jdbc.update("DELETE FROM audit_archive_batch WHERE id=?", batch.id());
    jdbc.update(
        "INSERT INTO audit_archive_batch(id,cutoff,rows,digest,created_at) VALUES (?,?,?,?,?)",
        batch.id(),
        Timestamp.from(batch.cutoff()),
        batch.rows(),
        "0".repeat(64),
        Timestamp.from(batch.createdAt()));
    assertEquals(
        409,
        rejected(() -> cold.importFromCold(operator(), batch.id(), null)).getStatusCode().value());
    assertEquals(0, archivedCount());
  }

  @Test
  void importRollsBackWhenExistingLiveRowsDoNotMatchTheDigest() {
    var batch = archiveTwo();
    assertNotNull(batch);
    cold.export(operator(), batch.id(), null);
    // Tamper with a live archive row; re-import sees the row already present and must fail the
    // post-insert digest check, rolling the transaction back.
    jdbc.update(
        "UPDATE audit_archive SET detail='{\"role\":\"X\"}'::jsonb WHERE id=(SELECT id FROM audit_archive ORDER BY id LIMIT 1)");
    assertEquals(
        409,
        rejected(() -> cold.importFromCold(operator(), batch.id(), null)).getStatusCode().value());
    assertEquals(
        0,
        jdbc.queryForObject(
            "SELECT count(*) FROM auth_audit WHERE action='AUDIT_COLD_IMPORTED'", Integer.class));
  }

  private int archivedCount() {
    return jdbc.queryForObject("SELECT count(*) FROM audit_archive", Integer.class);
  }

  @AfterAll
  void stop() throws Exception {
    if (pg != null) pg.close();
  }
}
