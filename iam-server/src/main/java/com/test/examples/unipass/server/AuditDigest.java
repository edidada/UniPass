package com.test.examples.unipass.server;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Canonical SHA-256 digest over the archived rows of one batch. The same canonical line format is
 * used for the live archive table and for the cold-store copy, so a digest computed on one side can
 * be checked on the other.
 */
final class AuditDigest {
  private static final Set<String> TABLES = Set.of("audit_archive", "audit_cold_archive");

  private AuditDigest() {}

  static String compute(JdbcTemplate jdbc, String table, UUID batchId) {
    if (!TABLES.contains(table)) throw new IllegalArgumentException("Unknown archive table");
    MessageDigest sha;
    try {
      sha = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException impossible) {
      throw new IllegalStateException(impossible);
    }
    String sql =
        "SELECT id,user_id,action,trace_id,login_id,result,client_id,source_ip,operation_id,detail::text AS detail,created_at "
            + "FROM "
            + table
            + " WHERE batch_id=? ORDER BY created_at, id";
    jdbc.query(
        sql,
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
