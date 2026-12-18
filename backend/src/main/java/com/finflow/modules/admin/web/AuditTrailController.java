package com.finflow.modules.admin.web;

import com.finflow.modules.admin.audit.AuditTrailService;
import com.finflow.modules.admin.generated.api.AuditTrailApi;
import com.finflow.modules.admin.generated.dto.AuditDetail;
import com.finflow.modules.admin.generated.dto.AuditOperation;
import com.finflow.modules.admin.generated.dto.AuditPage;
import com.finflow.modules.admin.generated.dto.AuditSource;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;
import java.util.List;

@RestController
@PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:AUDIT_READ')")
public class AuditTrailController implements AuditTrailApi {

    private final AuditTrailService auditTrail;

    public AuditTrailController(AuditTrailService auditTrail) {
        this.auditTrail = auditTrail;
    }

    @Override
    public ResponseEntity<List<AuditSource>> listAuditSources() {
        return noStore(auditTrail.listSources());
    }

    @Override
    public ResponseEntity<AuditPage> listAuditRevisions(String cursor,
                                                      Integer size,
                                                      String module,
                                                      String entityType,
                                                      String actorRef,
                                                      AuditOperation operation,
                                                      LocalDate from,
                                                      LocalDate to,
                                                      String maskedIp) {
        return noStore(auditTrail.listRevisions(cursor, size, module, entityType, actorRef, operation, from, to, maskedIp));
    }

    @Override
    public ResponseEntity<AuditDetail> getAuditRevision(String revisionRef) {
        return noStore(auditTrail.getRevision(revisionRef));
    }

    private static <T> ResponseEntity<T> noStore(T body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
