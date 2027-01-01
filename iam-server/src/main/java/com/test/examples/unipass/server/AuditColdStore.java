package com.test.examples.unipass.server;

import com.test.examples.unipass.identity.Database;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.AbstractDataSource;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Connection holder for the optional cross-database cold audit store. The target PostgreSQL
 * database is configured independently from the main datasource; its schema lives under
 * db/coldstore with its own Flyway history table and is migrated lazily on first use.
 */
public final class AuditColdStore {
  public record ColdBatch(
      UUID id, Instant cutoff, long rows, String digest, Instant createdAt, Instant exportedAt) {}

  public record ColdStatus(boolean exported, long rows, boolean intact, Instant exportedAt) {}

  private final boolean enabled;
  private final String url;
  private final String username;
  private final String password;
  private final Database database;
  private final JdbcTemplate jdbc;
  private final TransactionTemplate tx;
  private volatile boolean schemaReady;

  public AuditColdStore(String url, String username, String password) {
    this.url = url;
    this.username = username;
    this.password = password;
    this.enabled = url != null && !url.isBlank();
    if (!enabled) {
      this.database = null;
      this.jdbc = null;
      this.tx = null;
      return;
    }
    if (username == null || username.isBlank() || password == null)
      throw new IllegalArgumentException("Cold store credentials required");
    this.database = new Database(url, username, password);
    DataSource source =
        new AbstractDataSource() {
          @Override
          public Connection getConnection() throws SQLException {
            return database.open();
          }

          @Override
          public Connection getConnection(String user, String secret) throws SQLException {
            throw new UnsupportedOperationException();
          }
        };
    this.jdbc = new JdbcTemplate(source);
    this.tx = new TransactionTemplate(new DataSourceTransactionManager(source));
    this.tx.setTimeout(10);
  }

  public boolean enabled() {
    return enabled;
  }

  public Database database() {
    return database;
  }

  void requireEnabled() {
    if (!enabled)
      throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Cold store unavailable");
  }

  JdbcTemplate jdbc() {
    requireEnabled();
    return jdbc;
  }

  TransactionTemplate tx() {
    requireEnabled();
    return tx;
  }

  /** Returns the cold JdbcTemplate after lazily migrating the cold schema on first use. */
  JdbcTemplate ready() {
    requireEnabled();
    if (!schemaReady) {
      synchronized (this) {
        if (!schemaReady) {
          Flyway.configure()
              .dataSource(url, username, password)
              .locations("classpath:db/coldstore")
              .table("audit_cold_schema_history")
              .load()
              .migrate();
          schemaReady = true;
        }
      }
    }
    return jdbc;
  }
}
