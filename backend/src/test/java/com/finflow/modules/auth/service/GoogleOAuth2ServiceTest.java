package com.finflow.modules.auth.service;

import com.finflow.config.GoogleOAuth2Properties;
import com.finflow.core.exception.AccountNotActiveException;
import com.finflow.core.exception.GoogleSignInException;
import com.finflow.modules.auth.dto.request.OAuth2CallbackRequest;
import com.finflow.modules.auth.dto.response.MfaChallengeResponse;
import com.finflow.modules.auth.entity.FederatedIdentity;
import com.finflow.modules.auth.repository.FederatedIdentityRepository;
import com.finflow.modules.foundation.entity.Role;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.RoleRepository;
import com.finflow.modules.foundation.repository.UserRepository;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionOperations;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class GoogleOAuth2ServiceTest {
    private static final String EMAIL = "someone@gmail.com";
    private static final String STATE = "s".repeat(43);
    private static final String BROWSER = "b".repeat(43);
    private final GoogleOidcClient google = mock(GoogleOidcClient.class);
    private final GoogleAuthorizationAttempts attempts = mock(GoogleAuthorizationAttempts.class);
    private final FederatedIdentityRepository identities = mock(FederatedIdentityRepository.class);
    private final UserRepository users = mock(UserRepository.class);
    private final RoleRepository roles = mock(RoleRepository.class);
    private final PasswordEncoder passwords = mock(PasswordEncoder.class);
    private final AuthService auth = mock(AuthService.class);
    private final GoogleOAuth2Service service = new GoogleOAuth2Service(
            new GoogleOAuth2Properties(true, "test-client", "test-secret", "https://app.example.test/callback"),
            google, attempts, identities, users, roles,
            passwords, auth, mock(EntityManager.class), mock(JdbcTemplate.class), TransactionOperations.withoutTransaction());

    @BeforeEach
    void validAttempt() {
        when(attempts.consume(STATE, BROWSER)).thenReturn(new GoogleAuthorizationAttempts.Proof("verifier", "nonce"));
        when(google.exchange("code", "verifier", "nonce"))
                .thenReturn(new GoogleOidcClient.Profile("subject", EMAIL, "Test", "User", true));
    }

    @Test
    void optInRequiresCredentialsAndAnAllowedRedirect() {
        assertThat(new GoogleOAuth2Properties(false, "client", "secret", "https://app.example.test/callback").available()).isFalse();
        assertThat(new GoogleOAuth2Properties(true, "client", "", "https://app.example.test/callback").available()).isFalse();
        assertThat(new GoogleOAuth2Properties(true, "client", "secret", "http://app.example.test/callback").available()).isFalse();
        assertThat(new GoogleOAuth2Properties(true, "client", "secret", "http://localhost:5173/callback").available()).isTrue();
    }

    @Test
    void invalidBrowserAttemptNeverExchangesCode() {
        when(attempts.consume(STATE, BROWSER)).thenThrow(GoogleSignInException.invalidAttempt());
        assertThatThrownBy(this::callback).isInstanceOf(GoogleSignInException.class);
        verifyNoInteractions(google, identities, users, auth);
    }

    @Test
    void activeEmailMatchLinksAndReturnsSharedMfaChallenge() {
        User user = emailMatch("ACTIVE");
        var challenge = mock(MfaChallengeResponse.class);
        when(auth.authenticateAfterPrimaryProof(user, "ip", "agent")).thenReturn(challenge);
        assertThat(callback()).isEqualTo(new GoogleOAuth2Service.SignedIn(challenge));
        verify(identities).saveAndFlush(argThat(link -> link.getUserId().equals(user.getId())
                && link.getProviderSubjectId().equals("subject")));
    }

    @Test
    void linkedSubjectTakesPrecedenceOverEmailAndRemainsUsableWithoutEmailAuthority() {
        User user = account("ACTIVE");
        when(google.exchange("code", "verifier", "nonce"))
                .thenReturn(new GoogleOidcClient.Profile("subject", "changed@example.test", null, null, false));
        when(identities.findByProviderAndProviderSubjectId("GOOGLE", "subject"))
                .thenReturn(Optional.of(new FederatedIdentity(user.getId(), "GOOGLE", "subject", EMAIL)));
        callback();
        verify(auth).authenticateAfterPrimaryProof(user, "ip", "agent");
        verify(users, never()).findAll();
        verify(identities, never()).saveAndFlush(any());
    }

    @Test
    void pendingAccountIsDeniedWithoutLinking() {
        User user = emailMatch("PENDING_APPROVAL");
        when(auth.authenticateAfterPrimaryProof(user, "ip", "agent"))
                .thenThrow(new AccountNotActiveException("PENDING_APPROVAL", "Pending"));
        assertThatThrownBy(this::callback).isInstanceOf(AccountNotActiveException.class);
        verify(identities, never()).saveAndFlush(any());
    }

    @Test
    void verifiedThirdPartyEmailCannotClaimAnExistingAccount() {
        emailMatch("ACTIVE");
        when(google.exchange("code", "verifier", "nonce"))
                .thenReturn(new GoogleOidcClient.Profile("subject", EMAIL, null, null, false));
        assertThatThrownBy(this::callback).isInstanceOf(GoogleSignInException.class);
        verify(identities, never()).saveAndFlush(any());
        verifyNoInteractions(auth);
    }

    @Test
    void newIdentityIsProvisionedPendingWithoutCredentials() {
        when(roles.findByName("END_USER")).thenReturn(Optional.of(new Role("END_USER", "Member")));
        when(passwords.encode(anyString())).thenReturn("unusable-random-password-hash");
        UUID id = UUID.randomUUID();
        when(users.saveAndFlush(any())).thenAnswer(call -> {
            User user = call.getArgument(0);
            assertThat(user.getStatus()).isEqualTo("PENDING_APPROVAL");
            assertThat(user.getPasswordHash()).isEqualTo("unusable-random-password-hash");
            assertThat(user.getEmail()).isEqualTo(EMAIL);
            user.setId(id);
            return user;
        });
        assertThat(callback()).isInstanceOfSatisfying(GoogleOAuth2Service.Registered.class,
                result -> assertThat(result.response().getStatus()).isEqualTo("PENDING_APPROVAL"));
        verify(identities).saveAndFlush(argThat(link -> link.getUserId().equals(id)));
        verifyNoInteractions(auth);
    }

    private User emailMatch(String status) {
        User user = account(status);
        when(users.findAll()).thenReturn(List.of(user));
        return user;
    }

    private User account(String status) {
        var user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail(EMAIL);
        user.setStatus(status);
        when(users.findByIdForUpdate(user.getId())).thenReturn(Optional.of(user));
        return user;
    }

    private GoogleOAuth2Service.CallbackResult callback() {
        return service.callback(new OAuth2CallbackRequest("code", STATE), BROWSER, "ip", "agent");
    }
}
