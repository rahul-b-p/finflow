package com.finflow.modules.admin.audit;

import com.finflow.modules.admin.audit.AuditProjection.SourceTemplate;
import com.finflow.modules.admin.audit.AuditReadRepository.AuditDetailRow;
import com.finflow.modules.admin.audit.AuditReadRepository.AuditFilter;
import com.finflow.modules.admin.audit.AuditReadRepository.AuditRow;
import com.finflow.modules.admin.audit.AuditReadRepository.CursorAnchor;
import com.finflow.modules.admin.audit.AuditReadRepository.PageResult;
import com.finflow.modules.admin.generated.dto.AuditDetail;
import com.finflow.modules.admin.generated.dto.AuditOperation;
import com.finflow.modules.admin.generated.dto.AuditPage;
import com.finflow.modules.admin.generated.dto.AuditSource;
import com.finflow.modules.admin.generated.dto.AuditSummary;
import com.finflow.modules.admin.security.AdminReferenceResolver;
import com.finflow.modules.admin.security.AdminReferenceResolver.Purpose;
import com.finflow.modules.admin.web.AdminProblemException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;

import static com.finflow.modules.admin.web.AdminProblemException.Code.RESOURCE_NOT_FOUND;
import static com.finflow.modules.admin.web.AdminProblemException.Code.VALIDATION_FAILED;

@Service
public class AuditTrailService {

    private static final String CAN_READ_AUDIT = "@rbacPrivileges.allows(authentication, 'ADMIN:AUDIT_READ')";
    private static final int REVISION_REF_BYTES = 9;
    private static final int CURSOR_BYTES = 53;
    private static final int MAX_ENTITY_REF_KEY_BYTES = 160;

    private final AuditReadRepository repository;
    private final AdminReferenceResolver references;

    public AuditTrailService(AuditReadRepository repository, AdminReferenceResolver references) {
        this.repository = repository;
        this.references = references;
    }

    @PreAuthorize(CAN_READ_AUDIT)
    @Transactional(readOnly = true)
    public List<AuditSource> listSources() {
        return repository.sourcesByModule().entrySet().stream()
                .map(entry -> new AuditSource(
                        entry.getKey(),
                        entry.getValue().stream().map(SourceTemplate::entityType).toList()))
                .toList();
    }

    @PreAuthorize(CAN_READ_AUDIT)
    @Transactional(readOnly = true)
    public AuditPage listRevisions(String cursor,
                                   Integer size,
                                   String module,
                                   String entityType,
                                   String actorRef,
                                   AuditOperation operation,
                                   LocalDate from,
                                   LocalDate to,
                                   String maskedIp) {
        int pageSize = size == null ? 25 : size;
        if (pageSize < 1 || pageSize > 100) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        String normModule = normalizeOptional(module);
        String normEntity = normalizeOptional(entityType);
        String normActor = normalizeOptional(actorRef);
        String normIp = normalizeOptional(maskedIp);

        if (normEntity != null && normModule == null) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        if (normModule != null && !repository.hasModule(normModule)) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        if (normEntity != null && repository.findActiveSource(normModule, normEntity).isEmpty()) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        if (from != null && to != null && from.isAfter(to)) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }

        String safeIpFilter = normIp == null ? null : AuditProjection.normalizeMaskedIp(normIp);
        byte[] filterFingerprint = fingerprint(normModule, normEntity, normActor, operation, from, to, normIp);
        CursorAnchor anchor = cursor == null ? null : decodeCursor(cursor, filterFingerprint);

        if (normActor != null && !AuditProjection.isVerifiedActor(normActor)) {
            return new AuditPage(List.of());
        }
        if (normIp != null && safeIpFilter == null) {
            return new AuditPage(List.of());
        }

        AuditFilter filter = new AuditFilter(normModule, normEntity, normActor, operation, from, to, safeIpFilter);
        PageResult result = repository.search(filter, anchor, pageSize);

        List<AuditSummary> items = result.items().stream().map(this::toSummary).toList();
        AuditPage page = new AuditPage(items);
        result.nextCursor().ifPresent(next -> page.setNextCursor(encodeCursor(next, filterFingerprint)));
        return page;
    }

    @PreAuthorize(CAN_READ_AUDIT)
    @Transactional(readOnly = true)
    public AuditDetail getRevision(String revisionRef) {
        byte[] payload = references.decodePayload(revisionRef, Purpose.AUDIT_REVISION, REVISION_REF_BYTES);
        if (payload.length != REVISION_REF_BYTES) {
            throw new AdminProblemException(RESOURCE_NOT_FOUND);
        }
        ByteBuffer buf = ByteBuffer.wrap(payload);
        int ordinal = buf.get() & 0xFF;
        long auditId = buf.getLong();
        if (auditId <= 0) {
            throw new AdminProblemException(RESOURCE_NOT_FOUND);
        }
        SourceTemplate source = repository.findByOrdinal(ordinal)
                .orElseThrow(() -> new AdminProblemException(RESOURCE_NOT_FOUND));
        AuditDetailRow row = repository.findDetail(source, auditId)
                .orElseThrow(() -> new AdminProblemException(RESOURCE_NOT_FOUND));

        var summary = row.summary();
        var projected = AuditProjection.projectDetail(source, summary.operation(), row.rawDiff());
        AuditDetail detail = new AuditDetail(
                encodeRevisionRef(source.ordinal(), summary.auditId()),
                source.module(),
                source.entityType(),
                summary.operation(),
                summary.occurredAt().atOffset(ZoneOffset.UTC),
                projected.capture(),
                projected.changes());
        detail.setEntityRef(encodeEntityRef(source.ordinal(), summary.entityKey()));
        detail.setActorRef(AuditProjection.projectActor(summary.rawModifiedBy()));
        detail.setMaskedIp(AuditProjection.normalizeMaskedIp(summary.rawIpAddress()));
        return detail;
    }

    private AuditSummary toSummary(AuditRow row) {
        AuditSummary summary = new AuditSummary(
                encodeRevisionRef(row.source().ordinal(), row.auditId()),
                row.source().module(),
                row.source().entityType(),
                row.operation(),
                row.occurredAt().atOffset(ZoneOffset.UTC));
        summary.setEntityRef(encodeEntityRef(row.source().ordinal(), row.entityKey()));
        summary.setActorRef(AuditProjection.projectActor(row.rawModifiedBy()));
        summary.setMaskedIp(AuditProjection.normalizeMaskedIp(row.rawIpAddress()));
        return summary;
    }

    private String encodeRevisionRef(int ordinal, long auditId) {
        ByteBuffer buf = ByteBuffer.allocate(REVISION_REF_BYTES);
        buf.put((byte) ordinal);
        buf.putLong(auditId);
        return references.encodePayload(buf.array(), Purpose.AUDIT_REVISION);
    }

    private String encodeEntityRef(int ordinal, String entityKey) {
        if (entityKey == null || entityKey.isBlank()) {
            return null;
        }
        byte[] keyBytes = entityKey.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length > MAX_ENTITY_REF_KEY_BYTES) {
            keyBytes = sha256(keyBytes);
        }
        ByteBuffer buf = ByteBuffer.allocate(1 + keyBytes.length);
        buf.put((byte) ordinal);
        buf.put(keyBytes);
        return references.encodePayload(buf.array(), Purpose.AUDIT_ENTITY);
    }

    private String encodeCursor(CursorAnchor anchor, byte[] fingerprint) {
        ByteBuffer buf = ByteBuffer.allocate(CURSOR_BYTES);
        buf.put((byte) anchor.sourceOrdinal());
        buf.putLong(anchor.occurredAt().getEpochSecond());
        buf.putInt(anchor.occurredAt().getNano());
        buf.putLong(anchor.auditId());
        buf.put(fingerprint);
        return references.encodePayload(buf.array(), Purpose.AUDIT_CURSOR);
    }

    private CursorAnchor decodeCursor(String cursor, byte[] expectedFingerprint) {
        byte[] payload = references.decodePayload(cursor, Purpose.AUDIT_CURSOR, CURSOR_BYTES);
        if (payload.length != CURSOR_BYTES) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        ByteBuffer buf = ByteBuffer.wrap(payload);
        int ordinal = buf.get() & 0xFF;
        long epochSeconds = buf.getLong();
        int nanos = buf.getInt();
        long auditId = buf.getLong();
        byte[] cursorFingerprint = new byte[32];
        buf.get(cursorFingerprint);
        if (nanos < 0 || nanos >= 1_000_000_000 || auditId <= 0 || repository.findByOrdinal(ordinal).isEmpty()) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        if (!MessageDigest.isEqual(cursorFingerprint, expectedFingerprint)) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        return new CursorAnchor(ordinal, Instant.ofEpochSecond(epochSeconds, nanos), auditId);
    }

    private static String normalizeOptional(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        return trimmed;
    }

    private static byte[] fingerprint(String module,
                                      String entityType,
                                      String actorRef,
                                      AuditOperation operation,
                                      LocalDate from,
                                      LocalDate to,
                                      String maskedIp) {
        String canonical = String.join("\0",
                nullToEmpty(module),
                nullToEmpty(entityType),
                nullToEmpty(actorRef),
                operation == null ? "" : operation.name(),
                from == null ? "" : from.toString(),
                to == null ? "" : to.toString(),
                nullToEmpty(maskedIp));
        return sha256(canonical.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
