package com.finflow.modules.rbac;

import com.finflow.core.exception.IdDecryptionException;
import com.finflow.core.exception.RbacProblemException;
import com.finflow.core.exception.RbacProblemException.Code;
import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.service.SessionData;
import com.finflow.modules.auth.service.SessionService;
import com.finflow.modules.rbac.security.RbacReferenceResolver;
import com.finflow.modules.rbac.security.RbacReferenceResolver.Purpose;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class RbacReferenceResolverTest {

    private final IdObfuscationService ids = new IdObfuscationService();
    private final SessionService sessions = mock(SessionService.class);
    private final RbacReferenceResolver resolver = new RbacReferenceResolver(ids, sessions);
    private final UUID user = UUID.randomUUID();
    private final String sessionId = UUID.randomUUID().toString();
    private final String key = ids.generateSessionKey();

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void scopeAndSessionAreAuthenticatedSeparatelyFromLegacyAuthTokens() {
        signIn(key);
        when(sessions.recordReferenceDecode(sessionId, user, key, true)).thenReturn(true);
        when(sessions.recordReferenceDecode(sessionId, user, key, false)).thenReturn(true);
        UUID target = UUID.randomUUID();
        String reference = resolver.encode(target, Purpose.ACCOUNT);
        assertThat(reference).startsWith("id_v1_").doesNotContain(target.toString());
        assertThat(resolver.decode(reference, Purpose.ACCOUNT)).isEqualTo(target);
        assertCode(() -> resolver.decode(reference, Purpose.REQUEST), Code.ID_DECRYPTION_FAILED);
        assertCode(() -> resolver.decode(ids.obfuscate(target, key), Purpose.ACCOUNT), Code.ID_DECRYPTION_FAILED);
        assertThatThrownBy(() -> ids.deobfuscate(reference, key)).isInstanceOf(IdDecryptionException.class);

        String differentKey = ids.generateSessionKey();
        signIn(differentKey);
        when(sessions.recordReferenceDecode(sessionId, user, differentKey, false)).thenReturn(true);
        assertCode(() -> resolver.decode(reference, Purpose.ACCOUNT), Code.ID_DECRYPTION_FAILED);
    }

    @Test
    void missingAuthenticationDoesNotReadSessionOrCountFailures() {
        assertCode(() -> resolver.decode("invalid", Purpose.ACCOUNT), Code.INVALID_CREDENTIALS);
        verifyNoInteractions(sessions);
    }

    @Test
    void corruptSessionKeyIsUnavailableWithoutCountingAsADecodeFailure() {
        signIn("not-a-session-key");
        assertCode(() -> resolver.decode("invalid", Purpose.ACCOUNT), Code.RBAC_UNAVAILABLE);
        assertCode(() -> resolver.encode(user, Purpose.ACCOUNT), Code.RBAC_UNAVAILABLE);
        verify(sessions, never()).recordReferenceDecode(any(), any(), any(), anyBoolean());
    }

    @Test
    void storageFailureDoesNotReturnAStaleReferenceErrorOrLeakDiagnostics() {
        signIn(key);
        when(sessions.recordReferenceDecode(sessionId, user, key, false))
                .thenThrow(new DataAccessResourceFailureException("sensitive diagnostics"));
        assertThatThrownBy(() -> resolver.decode("invalid", Purpose.REQUEST))
                .isInstanceOfSatisfying(RbacProblemException.class, ex -> {
                    assertThat(ex.getCode()).isEqualTo(Code.RBAC_UNAVAILABLE);
                    assertThat(ex.getMessage()).doesNotContain("sensitive diagnostics");
                    assertThat(ex.getCause()).isNull();
                });
    }

    private void signIn(String encryptionKey) {
        var principal = new UserPrincipal(user, "user@example.test", sessionId, List.of());
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()));
        when(sessions.getReferenceSession(sessionId)).thenReturn(Optional.of(
                new SessionData(sessionId, user, encryptionKey, "ACTIVE", List.of(), null, null)));
    }

    private static void assertCode(Runnable action, Code code) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(RbacProblemException.class,
                ex -> assertThat(ex.getCode()).isEqualTo(code));
    }
}
