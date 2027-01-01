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
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Rehearses the V21 rollback script against a real PostgreSQL instance: the partitioned archive
 * table is converted back to a plain V20 table without losing archived rows, the V21 schema history
 * entry is removed, and re-applying V21 re-partitions the restored rows.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AuditRollbackDrillIT {
  private static final UUID OPERATOR = new UUID(0, 1);
  private static final Instant NOW = Instant.parse("2026-10-24T00:00:00Z");
  private EmbeddedPostgres pg;
  private JdbcTemplate jdbc;
  private TransactionTemplate tx;
  private AuditArchiveService archives;
  private AuditMaintenanceService maintenance;

  @BeforeAll
  void start() throws Exception {
    System.setProperty(
        "ot.epg.working-dir",
        Files.createDirectories(Path.of("target", "audit-rollback", "postgres"))
            .toAbsolutePath()
            .toString());
    pg =
        EmbeddedPostgres.builder()
            .setPort(0)
            .setServerConfig("listen_addresses", "127.0.0.1")
            .start();
    jdbc = new JdbcTemplate(pg.getPostgresDatabase());
    tx = new TransactionTemplate(new DataSourceTransactionManager(jdbc.getDataSource()));
    tx.setTimeout(10);
    Clock clock = Clock.fixed(NOW, ZoneId.of("UTC"));
    archives = new AuditArchiveService(jdbc, tx, clock);
    AccountState accounts = Mockito.mock(AccountState.class);
    MfaService mfa = Mockito.mock(MfaService.class);
    Mockito.when(mfa.recent(Mockito.any())).thenReturn(true);
    Mockito.when(accounts.roles(OPERATOR)).thenReturn(List.of("ROLE_SYSTEM_ADMIN"));
    maintenance =
        new AuditMaintenanceService(
            archives, tx, accounts, mfa, new AdminAuditService(jdbc, clock), clock);
  }

  @BeforeEach
  void seed() {
    Flyway.configure().dataSource(jdbc.getDataSource()).cleanDisabled(false).load().clean();
    Flyway.configure().dataSource(jdbc.getDataSource()).load().migrate();
    jdbc.update("INSERT INTO import_source(source_id,cursor_value) VALUES ('rollback-test','1')");
    jdbc.update(
        """
        INSERT INTO iam_user(id,employee_no,directory_id,directory_type,ldap_dn,display_name,status,source_id,source_version,auth_epoch)
        VALUES (?,'operator',?,'OPENLDAP','uid=operator','Test','ACTIVE','rollback-test',1,5)
        """,
        OPERATOR,
        UUID.randomUUID());
  }

  private IdentityPrincipal operator() {
    return new IdentityPrincipal(
        OPERATOR,
        5,
        NOW,
        List.of("ROLE_SYSTEM_ADMIN"),
        NOW,
        IdentityPrincipal.Method.PASSWORD,
        NOW,
        UUID.randomUUID());
  }

  private AuditArchiveService.Batch archiveTwoMonths() {
    for (String instant : List.of("2025-09-15T10:00:00Z", "2026-04-02T10:00:00Z"))
      jdbc.update(
          "INSERT INTO auth_audit(id,action,trace_id,detail,created_at) VALUES (?,'ROLE_GRANTED',?,'{}'::jsonb,?)",
          UUID.randomUUID(),
          UUID.randomUUID(),
          Timestamp.from(Instant.parse(instant)));
    return maintenance.archive(operator(), NOW.minus(Duration.ofDays(180)), 100, null);
  }

  private void applyScript(String resource) throws Exception {
    Path path = Path.of("..", "scripts", resource);
    String script = Files.readString(path);
    StringBuilder statement = new StringBuilder();
    try (var connection = pg.getPostgresDatabase().getConnection();
        var cursor = connection.createStatement()) {
      for (String line : script.split("\n")) {
        String trimmed = line.trim();
        if (trimmed.startsWith("--")) continue;
        statement.append(line).append('\n');
        if (trimmed.endsWith(";")) {
          cursor.execute(statement.toString());
          statement.setLength(0);
        }
      }
      if (!statement.toString().isBlank()) cursor.execute(statement.toString());
    }
  }

  private String relkind(String relation) {
    return jdbc.queryForObject(
        "SELECT relkind FROM pg_class WHERE relname=?", String.class, relation);
  }

  private int partitions() {
    return jdbc.queryForObject(
        "SELECT count(*) FROM pg_inherits WHERE inhparent='audit_archive'::regclass",
        Integer.class);
  }

  @Test
  void rollbackScriptRestoresPlainTableWithIntactRowsAndHistory() throws Exception {
    var batch = archiveTwoMonths();
    assertNotNull(batch);
    assertEquals("p", relkind("audit_archive"));
    assertTrue(partitions() >= 2);
    applyScript("rollback-audit-partition.sql");
    assertEquals("r", relkind("audit_archive"));
    assertEquals(0, partitions());
    assertEquals(
        1,
        jdbc.queryForObject(
            "SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid WHERE c.relname='audit_archive' AND i.indisprimary",
            Integer.class));
    assertEquals(
        0,
        jdbc.queryForObject(
            "SELECT count(*) FROM flyway_schema_history WHERE version='21'", Integer.class));
    assertTrue(archives.verify(batch.id()).intact());
    assertEquals(2, jdbc.queryForObject("SELECT count(*) FROM audit_archive", Integer.class));
    // The previous version expects ON CONFLICT (id); the restored primary key makes it usable.
    UUID existing =
        jdbc.queryForObject("SELECT id FROM audit_archive ORDER BY id LIMIT 1", UUID.class);
    int duplicate =
        jdbc.update(
            "INSERT INTO audit_archive(id,action,trace_id,result,detail,created_at,batch_id) VALUES (?,'X',?,'SUCCESS','{}'::jsonb,now(),?) ON CONFLICT (id) DO NOTHING",
            existing,
            UUID.randomUUID(),
            batch.id());
    assertEquals(0, duplicate);
    assertEquals(2, maintenance.restore(operator(), batch.id(), null));
  }

  @Test
  void reapplyingV21AfterRollbackRepartitionsRestoredRows() throws Exception {
    var batch = archiveTwoMonths();
    assertNotNull(batch);
    applyScript("rollback-audit-partition.sql");
    assertEquals("r", relkind("audit_archive"));
    Flyway.configure().dataSource(jdbc.getDataSource()).load().migrate();
    assertEquals("p", relkind("audit_archive"));
    assertTrue(partitions() >= 2);
    assertTrue(archives.verify(batch.id()).intact());
    assertEquals(2, jdbc.queryForObject("SELECT count(*) FROM audit_archive", Integer.class));
    assertEquals(
        1,
        jdbc.queryForObject(
            "SELECT count(*) FROM flyway_schema_history WHERE version='21'", Integer.class));
    assertEquals(2, maintenance.restore(operator(), batch.id(), null));
  }

  @AfterAll
  void stop() throws Exception {
    if (pg != null) pg.close();
  }
}
