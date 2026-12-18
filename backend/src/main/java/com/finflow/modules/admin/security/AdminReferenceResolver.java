package com.finflow.modules.admin.security;

import com.finflow.core.exception.IdDecryptionException;
import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.admin.web.AdminProblemException;
import com.finflow.modules.admin.web.AdminProblemException.Code;
import com.finflow.modules.auth.service.SessionData;
import com.finflow.modules.auth.service.SessionService;
import org.springframework.dao.DataAccessException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Objects;
import java.util.UUID;

/**
 * Translates session- and purpose-scoped UUIDs. Callers enforce privileges and resource scope,
 * check existence, and compare revisions independently of decoding.
 *
 * Audit composite references and cursors are not UUIDs. Add typed methods with separately
 * versioned purposes and bounded authenticated payloads for them, reusing the session and
 * decode-outcome checks below. A cursor payload should carry the paging tuple and a fingerprint
 * of the normalized query; compare the fingerprint after authentication so a query mismatch is
 * VALIDATION_FAILED, not a counted decode failure. Do not pass raw filters as purpose strings.
 */
@Component
public class AdminReferenceResolver {

    private static final int MAX_REFERENCE_LENGTH = 2048;
    private static final int DIRECTORY_CURSOR_BYTES = 16 + 8 + 4 + 32;

    public enum Purpose {
        REGISTRATION("finflow:admin:registration:v1"),
        REGISTRATION_CURSOR("finflow:admin:registration-cursor:v1"),
        ACCOUNT("finflow:admin:account:v1"),
        DIRECTORY_CURSOR("finflow:admin:directory-cursor:v1"),
        AUDIT_REVISION("finflow:admin:audit-revision:v1"),
        AUDIT_ENTITY("finflow:admin:audit-entity:v1"),
        AUDIT_CURSOR("finflow:admin:audit-cursor:v1");

        private final String scope;

        Purpose(String scope) {
            this.scope = scope;
        }
    }

    private final IdObfuscationService ids;
    private final SessionService sessions;

    public AdminReferenceResolver(IdObfuscationService ids, SessionService sessions) {
        this.ids = ids;
        this.sessions = sessions;
    }

    public String encode(UUID id, Purpose purpose) {
        Objects.requireNonNull(id);
        Objects.requireNonNull(purpose);
        SessionData session = currentSession();
        try {
            return ids.obfuscateScoped(id, session.getSessionEncryptionKey(), purpose.scope);
        } catch (IdDecryptionException | IllegalStateException ex) {
            throw new AdminProblemException(Code.ADMIN_UNAVAILABLE);
        }
    }

    public UUID decode(String reference, Purpose purpose) {
        Objects.requireNonNull(purpose);
        if (reference == null || reference.length() > MAX_REFERENCE_LENGTH || reference.isBlank()) {
            throw new AdminProblemException(Code.VALIDATION_FAILED);
        }
        SessionData session = currentSession();
        UUID id;
        try {
            id = ids.deobfuscateScoped(reference, session.getSessionEncryptionKey(), purpose.scope);
        } catch (IdDecryptionException ex) {
            recordDecode(session, false);
            throw new AdminProblemException(Code.ID_DECRYPTION_FAILED);
        } catch (IllegalStateException ex) {
            throw new AdminProblemException(Code.ADMIN_UNAVAILABLE);
        }
        recordDecode(session, true);
        return id;
    }

    public String encodePayload(byte[] payload, Purpose purpose) {
        Objects.requireNonNull(payload);
        Objects.requireNonNull(purpose);
        SessionData session = currentSession();
        try {
            return ids.obfuscateScopedPayload(payload, session.getSessionEncryptionKey(), purpose.scope);
        } catch (IdDecryptionException | IllegalStateException ex) {
            throw new AdminProblemException(Code.ADMIN_UNAVAILABLE);
        }
    }

    public byte[] decodePayload(String reference, Purpose purpose, int maxPayloadBytes) {
        Objects.requireNonNull(purpose);
        if (reference == null || reference.length() > MAX_REFERENCE_LENGTH || reference.isBlank()) {
            throw new AdminProblemException(Code.VALIDATION_FAILED);
        }
        SessionData session = currentSession();
        byte[] payload;
        try {
            payload = ids.deobfuscateScopedPayload(reference, session.getSessionEncryptionKey(),
                    purpose.scope, maxPayloadBytes);
        } catch (IdDecryptionException ex) {
            recordDecode(session, false);
            throw new AdminProblemException(Code.ID_DECRYPTION_FAILED);
        } catch (IllegalStateException ex) {
            throw new AdminProblemException(Code.ADMIN_UNAVAILABLE);
        }
        recordDecode(session, true);
        return payload;
    }

    public String encodeDirectoryCursor(UUID anchorId, OffsetDateTime anchorCreatedAt, byte[] queryFingerprint) {
        if (queryFingerprint == null || queryFingerprint.length != 32) {
            throw new IllegalArgumentException("Query fingerprint must be 32 bytes");
        }
        Instant instant = anchorCreatedAt.toInstant();
        ByteBuffer buffer = ByteBuffer.allocate(DIRECTORY_CURSOR_BYTES);
        buffer.putLong(anchorId.getMostSignificantBits());
        buffer.putLong(anchorId.getLeastSignificantBits());
        buffer.putLong(instant.getEpochSecond());
        buffer.putInt(instant.getNano());
        buffer.put(queryFingerprint);
        return encodePayload(buffer.array(), Purpose.DIRECTORY_CURSOR);
    }

    public DirectoryAnchor decodeDirectoryCursor(String cursor, byte[] expectedQueryFingerprint) {
        if (expectedQueryFingerprint == null || expectedQueryFingerprint.length != 32) {
            throw new IllegalArgumentException("Query fingerprint must be 32 bytes");
        }
        byte[] payload = decodePayload(cursor, Purpose.DIRECTORY_CURSOR, DIRECTORY_CURSOR_BYTES);
        if (payload.length != DIRECTORY_CURSOR_BYTES) {
            throw new AdminProblemException(Code.VALIDATION_FAILED);
        }
        ByteBuffer buffer = ByteBuffer.wrap(payload);
        UUID anchorId = new UUID(buffer.getLong(), buffer.getLong());
        long epochSeconds = buffer.getLong();
        int nanos = buffer.getInt();
        byte[] actualFingerprint = new byte[32];
        buffer.get(actualFingerprint);
        if (!MessageDigest.isEqual(actualFingerprint, expectedQueryFingerprint) || nanos < 0 || nanos >= 1_000_000_000) {
            throw new AdminProblemException(Code.VALIDATION_FAILED);
        }
        OffsetDateTime createdAt = OffsetDateTime.ofInstant(Instant.ofEpochSecond(epochSeconds, nanos), ZoneOffset.UTC);
        return new DirectoryAnchor(createdAt, anchorId);
    }

    public record DirectoryAnchor(OffsetDateTime createdAt, UUID id) {}

    private SessionData currentSession() {
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()
                || !(authentication.getPrincipal() instanceof UserPrincipal principal)
                || principal.getUserId() == null || principal.getSessionId() == null || principal.getSessionId().isBlank()) {
            throw new AdminProblemException(Code.INVALID_CREDENTIALS);
        }
        try {
            return sessions.getReferenceSession(principal.getSessionId())
                    .filter(session -> principal.getSessionId().equals(session.getSessionId())
                            && principal.getUserId().equals(session.getUserId())
                            && "ACTIVE".equalsIgnoreCase(session.getUserStatus()))
                    .orElseThrow(() -> new AdminProblemException(Code.INVALID_CREDENTIALS));
        } catch (DataAccessException | IllegalStateException ex) {
            throw new AdminProblemException(Code.ADMIN_UNAVAILABLE);
        }
    }

    private void recordDecode(SessionData session, boolean success) {
        try {
            if (sessions.recordReferenceDecode(session.getSessionId(), session.getUserId(),
                    session.getSessionEncryptionKey(), success)) return;
        } catch (DataAccessException | IllegalStateException ex) {
            throw new AdminProblemException(Code.ADMIN_UNAVAILABLE);
        }
        throw new AdminProblemException(Code.INVALID_CREDENTIALS);
    }
}
