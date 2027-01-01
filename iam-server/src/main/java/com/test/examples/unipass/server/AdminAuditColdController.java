package com.test.examples.unipass.server;

import jakarta.servlet.http.HttpServletRequest;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/admin/console/audit/archive/{batchId}/cold")
public final class AdminAuditColdController {
  private final AuditColdArchiveService cold;
  private final TrustedProxy proxies;

  public AdminAuditColdController(AuditColdArchiveService cold, TrustedProxy proxies) {
    this.cold = cold;
    this.proxies = proxies;
  }

  @GetMapping
  AuditColdStore.ColdStatus status(
      @AuthenticationPrincipal IdentityPrincipal principal, @PathVariable UUID batchId) {
    return cold.status(principal, batchId);
  }

  @PostMapping("/export")
  AuditColdStore.ColdStatus export(
      @AuthenticationPrincipal IdentityPrincipal principal,
      @PathVariable UUID batchId,
      HttpServletRequest request) {
    return cold.export(principal, batchId, proxies.resolve(request));
  }

  @PostMapping("/import")
  AuditColdArchiveService.Imported importFromCold(
      @AuthenticationPrincipal IdentityPrincipal principal,
      @PathVariable UUID batchId,
      HttpServletRequest request) {
    return cold.importFromCold(principal, batchId, proxies.resolve(request));
  }
}
