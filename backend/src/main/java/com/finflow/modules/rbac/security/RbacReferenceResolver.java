package com.finflow.modules.rbac.security;

import com.finflow.core.exception.IdDecryptionException;
import com.finflow.core.exception.RbacProblemException;
import com.finflow.core.exception.RbacProblemException.Code;
import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.service.SessionData;
import com.finflow.modules.auth.service.SessionService;
import org.springframework.dao.DataAccessException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

import java.util.Objects;
import java.util.UUID;

/** Translates session-scoped references only; callers separately enforce operation and resource scope. */
@Component
public class RbacReferenceResolver {

    public enum Purpose {
        ACCOUNT("finflow:rbac:account:v1"),
        REQUEST("finflow:rbac:request:v1");

        private final String scope;

        Purpose(String scope) {
            this.scope = scope;
        }
    }

    private final IdObfuscationService ids;
    private final SessionService sessions;

    public RbacReferenceResolver(IdObfuscationService ids, SessionService sessions) {
        this.ids = ids;
        this.sessions = sessions;
    }

    public String encode(UUID id, Purpose purpose) {
        Objects.requireNonNull(id);
        Objects.requireNonNull(purpose);
        SessionData session = currentSession();
        try {
            return ids.obfuscateScoped(id, session.getSessionEncryptionKey(), purpose.scope);
        } catch (IdDecryptionException ex) {
            throw new RbacProblemException(Code.RBAC_UNAVAILABLE);
        }
    }

    public UUID decode(String reference, Purpose purpose) {
        Objects.requireNonNull(purpose);
        SessionData session = currentSession();
        UUID id;
        try {
            id = ids.deobfuscateScoped(reference, session.getSessionEncryptionKey(), purpose.scope);
        } catch (IdDecryptionException ex) {
            recordDecode(session, false);
            throw new RbacProblemException(Code.ID_DECRYPTION_FAILED);
        } catch (IllegalStateException ex) {
            throw new RbacProblemException(Code.RBAC_UNAVAILABLE);
        }
        recordDecode(session, true);
        return id;
    }

    private SessionData currentSession() {
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()
                || !(authentication.getPrincipal() instanceof UserPrincipal principal)
                || principal.getUserId() == null || principal.getSessionId() == null || principal.getSessionId().isBlank()) {
            throw new RbacProblemException(Code.INVALID_CREDENTIALS);
        }
        try {
            return sessions.getReferenceSession(principal.getSessionId())
                    .filter(session -> principal.getUserId().equals(session.getUserId())
                            && "ACTIVE".equalsIgnoreCase(session.getUserStatus()))
                    .orElseThrow(() -> new RbacProblemException(Code.INVALID_CREDENTIALS));
        } catch (DataAccessException | IllegalStateException ex) {
            throw new RbacProblemException(Code.RBAC_UNAVAILABLE);
        }
    }

    private void recordDecode(SessionData session, boolean success) {
        try {
            if (sessions.recordReferenceDecode(session.getSessionId(), session.getUserId(),
                    session.getSessionEncryptionKey(), success)) return;
        } catch (DataAccessException | IllegalStateException ex) {
            throw new RbacProblemException(Code.RBAC_UNAVAILABLE);
        }
        throw new RbacProblemException(Code.INVALID_CREDENTIALS);
    }
}
