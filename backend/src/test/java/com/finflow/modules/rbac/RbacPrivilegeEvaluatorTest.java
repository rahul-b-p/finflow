package com.finflow.modules.rbac;

import com.finflow.core.exception.RbacProblemException;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.service.SessionData;
import com.finflow.modules.auth.service.SessionService;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static com.finflow.core.exception.RbacProblemException.Code.INVALID_CREDENTIALS;
import static com.finflow.core.exception.RbacProblemException.Code.RBAC_UNAVAILABLE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class RbacPrivilegeEvaluatorTest {
    private static final String SESSION_ID = "active-session";
    private static final String PRIVILEGE = "RBAC:DEFAULTS_WRITE";
    private static final List<String> SNAPSHOT_ROLES = List.of("SUPER_ADMIN");

    private final SessionService sessions = mock(SessionService.class);
    private final RbacIdentityPort identities = mock(RbacIdentityPort.class);
    private final RbacAccessRepository access = mock(RbacAccessRepository.class);
    private final RbacPrivilegeEvaluator evaluator = new RbacPrivilegeEvaluator(sessions, identities, access);
    private final UUID accountId = UUID.randomUUID();
    private final Authentication authentication = authentication(SESSION_ID);

    @Test
    void resolvesCurrentRoleAndPolicyOnEachCheckInsteadOfTrustingSnapshotRoles() {
        liveSession(accountId);
        when(identities.find(accountId)).thenReturn(account("ACTIVE", "END_USER"));
        when(access.effectivePrivileges(accountId, "END_USER")).thenReturn(Set.of("RBAC:SELF_READ"));
        assertThat(evaluator.allows(authentication, PRIVILEGE)).isFalse();

        when(identities.find(accountId)).thenReturn(account("ACTIVE", "SUPER_ADMIN"));
        when(access.effectivePrivileges(accountId, "SUPER_ADMIN")).thenReturn(Set.of(PRIVILEGE));
        assertThat(evaluator.allows(authentication, PRIVILEGE)).isTrue();

        when(access.effectivePrivileges(accountId, "SUPER_ADMIN")).thenReturn(Set.of());
        assertThat(evaluator.allows(authentication, PRIVILEGE)).isFalse();
    }

    @Test
    void activeAccountWithoutRoleHasNoPrivileges() {
        liveSession(accountId);
        when(identities.find(accountId)).thenReturn(account("ACTIVE", null));
        assertThat(evaluator.effective(authentication)).isEmpty();
        verifyNoInteractions(access);
    }

    @Test
    void rejectsMissingOrInvalidPrincipalBeforeReadingStorage() {
        assertProblem(null, INVALID_CREDENTIALS);
        assertProblem(UsernamePasswordAuthenticationToken.authenticated("not-a-user-principal", null, List.of()),
                INVALID_CREDENTIALS);
        assertProblem(UsernamePasswordAuthenticationToken.unauthenticated(authentication.getPrincipal(), null),
                INVALID_CREDENTIALS);
        assertProblem(authentication(" "), INVALID_CREDENTIALS);
        verifyNoInteractions(sessions, identities, access);
    }

    @Test
    void rejectsMissingSessionOrSessionForAnotherAccount() {
        when(sessions.getReferenceSession(SESSION_ID)).thenReturn(Optional.empty());
        assertProblem(authentication, INVALID_CREDENTIALS);
        liveSession(UUID.randomUUID());
        assertProblem(authentication, INVALID_CREDENTIALS);
        verifyNoInteractions(identities, access);
    }

    @Test
    void rejectsMissingOrInactiveAccountDespiteActiveSession() {
        liveSession(accountId);
        when(identities.find(accountId)).thenReturn(Optional.empty());
        assertProblem(authentication, INVALID_CREDENTIALS);
        when(identities.find(accountId)).thenReturn(account("SUSPENDED", "SUPER_ADMIN"));
        assertProblem(authentication, INVALID_CREDENTIALS);
        verifyNoInteractions(access);
    }

    @Test
    void distinguishesUnavailableSessionOrEntitlementStorageFromDenial() {
        liveSession(accountId);
        when(identities.find(accountId)).thenReturn(account("ACTIVE", "END_USER"));
        when(access.effectivePrivileges(accountId, "END_USER"))
                .thenThrow(new DataAccessResourceFailureException("database unavailable"));
        assertProblem(authentication, RBAC_UNAVAILABLE);

        when(sessions.getReferenceSession(SESSION_ID))
                .thenThrow(new DataAccessResourceFailureException("session storage unavailable"));
        assertProblem(authentication, RBAC_UNAVAILABLE);
    }

    private Authentication authentication(String sessionId) {
        var principal = new UserPrincipal(accountId, "user@example.test", sessionId, SNAPSHOT_ROLES);
        return UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities());
    }

    private void liveSession(UUID userId) {
        when(sessions.getReferenceSession(SESSION_ID)).thenReturn(Optional.of(
                new SessionData(SESSION_ID, userId, "session-key", "ACTIVE", SNAPSHOT_ROLES, null, null)));
    }

    private Optional<RbacIdentityPort.Account> account(String status, String role) {
        return Optional.of(new RbacIdentityPort.Account(accountId, status, role, null));
    }

    private void assertProblem(Authentication auth, RbacProblemException.Code code) {
        assertThatThrownBy(() -> evaluator.allows(auth, PRIVILEGE))
                .isInstanceOfSatisfying(RbacProblemException.class, problem -> assertThat(problem.getCode()).isEqualTo(code));
    }
}
