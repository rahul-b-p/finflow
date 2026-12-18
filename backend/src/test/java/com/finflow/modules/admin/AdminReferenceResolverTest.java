package com.finflow.modules.admin;

import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.admin.security.AdminReferenceResolver;
import com.finflow.modules.admin.security.AdminReferenceResolver.Purpose;
import com.finflow.modules.admin.web.AdminProblemException;
import com.finflow.modules.admin.web.AdminProblemException.Code;
import com.finflow.modules.auth.service.SessionData;
import com.finflow.modules.auth.service.SessionService;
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

class AdminReferenceResolverTest {

    private final IdObfuscationService ids = new IdObfuscationService();
    private final SessionService sessions = mock(SessionService.class);
    private final AdminReferenceResolver resolver = new AdminReferenceResolver(ids, sessions);
    private final UUID userId = UUID.randomUUID();
    private final String sessionId = UUID.randomUUID().toString();
    private final String key = ids.generateSessionKey();

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void roundTripsOnlyForTheExpectedPurposeAndSession() {
        signIn(sessionId, key);
        when(sessions.recordReferenceDecode(sessionId, userId, key, true)).thenReturn(true);
        when(sessions.recordReferenceDecode(sessionId, userId, key, false)).thenReturn(true);
        UUID target = UUID.randomUUID();
        String reference = resolver.encode(target, Purpose.ACCOUNT);
        assertThat(reference).startsWith(IdObfuscationService.PREFIX).doesNotContain(target.toString());
        assertThat(resolver.decode(reference, Purpose.ACCOUNT)).isEqualTo(target);
        verify(sessions).recordReferenceDecode(sessionId, userId, key, true);
        assertCode(() -> resolver.decode(reference, Purpose.REGISTRATION), Code.ID_DECRYPTION_FAILED);
        assertCode(() -> resolver.decode(ids.obfuscateScoped(target, key, "finflow:rbac:account:v1"), Purpose.ACCOUNT),
                Code.ID_DECRYPTION_FAILED);

        String otherSession = UUID.randomUUID().toString();
        String otherKey = ids.generateSessionKey();
        signIn(otherSession, otherKey);
        when(sessions.recordReferenceDecode(otherSession, userId, otherKey, false)).thenReturn(true);
        assertCode(() -> resolver.decode(reference, Purpose.ACCOUNT), Code.ID_DECRYPTION_FAILED);
        verify(sessions).recordReferenceDecode(otherSession, userId, otherKey, false);
    }

    @Test
    void missingOrOutOfBoundsInputDoesNotTouchSessionState() {
        assertCode(() -> resolver.decode(null, Purpose.ACCOUNT), Code.VALIDATION_FAILED);
        assertCode(() -> resolver.decode("  ", Purpose.ACCOUNT), Code.VALIDATION_FAILED);
        assertCode(() -> resolver.decode("x".repeat(2049), Purpose.ACCOUNT), Code.VALIDATION_FAILED);
        verifyNoInteractions(sessions);
    }

    @Test
    void missingOrIneligibleSessionDoesNotRecordDecodeFailure() {
        assertCode(() -> resolver.decode("invalid", Purpose.ACCOUNT), Code.INVALID_CREDENTIALS);
        verifyNoInteractions(sessions);
        signIn(sessionId, key);
        when(sessions.getReferenceSession(sessionId)).thenReturn(Optional.of(
                new SessionData(sessionId, userId, key, "SUSPENDED", List.of(), null, null)));
        assertCode(() -> resolver.decode("invalid", Purpose.ACCOUNT), Code.INVALID_CREDENTIALS);
        verify(sessions, never()).recordReferenceDecode(any(), any(), any(), anyBoolean());
    }

    @Test
    void unusableSessionAtOutcomeRecordingOverridesBothSuccessAndDecodeFailure() {
        signIn(sessionId, key);
        String reference = resolver.encode(UUID.randomUUID(), Purpose.ACCOUNT);
        assertCode(() -> resolver.decode(reference, Purpose.ACCOUNT), Code.INVALID_CREDENTIALS);
        assertCode(() -> resolver.decode(reference, Purpose.REGISTRATION), Code.INVALID_CREDENTIALS);
        verify(sessions).recordReferenceDecode(sessionId, userId, key, true);
        verify(sessions).recordReferenceDecode(sessionId, userId, key, false);
    }

    @Test
    void invalidKeyStateIsUnavailableAndDoesNotCountAsBadInput() {
        signIn(sessionId, "invalid-key");
        assertCode(() -> resolver.encode(userId, Purpose.ACCOUNT), Code.ADMIN_UNAVAILABLE);
        assertCode(() -> resolver.decode("invalid", Purpose.ACCOUNT), Code.ADMIN_UNAVAILABLE);
        verify(sessions, never()).recordReferenceDecode(any(), any(), any(), anyBoolean());
    }

    @Test
    void storageErrorsAreUnavailableWithNoAttachedDiagnostics() {
        signIn(sessionId, key);
        var failure = new DataAccessResourceFailureException("private diagnostic");
        when(sessions.recordReferenceDecode(sessionId, userId, key, false)).thenThrow(failure);
        assertCode(() -> resolver.decode("invalid", Purpose.ACCOUNT), Code.ADMIN_UNAVAILABLE);
        when(sessions.getReferenceSession(sessionId)).thenThrow(failure);
        assertCode(() -> resolver.decode("invalid", Purpose.ACCOUNT), Code.ADMIN_UNAVAILABLE);
    }

    private void signIn(String id, String encryptionKey) {
        var principal = new UserPrincipal(userId, "user@example.test", id, List.of());
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()));
        when(sessions.getReferenceSession(id)).thenReturn(Optional.of(
                new SessionData(id, userId, encryptionKey, "ACTIVE", List.of(), null, null)));
    }

    private static void assertCode(Runnable action, Code code) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(AdminProblemException.class, ex -> {
            assertThat(ex.getCode()).isEqualTo(code);
            assertThat(ex.getCause()).isNull();
            assertThat(ex.getMessage()).doesNotContain("private diagnostic", "invalid-key");
        });
    }
}
