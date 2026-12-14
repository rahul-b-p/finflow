package com.finflow.modules.auth.service;

import com.finflow.config.GoogleOAuth2Properties;
import com.finflow.core.exception.GoogleSignInException;
import com.finflow.modules.auth.dto.request.OAuth2CallbackRequest;
import com.finflow.modules.auth.dto.response.LoginResponse;
import com.finflow.modules.auth.dto.response.RegistrationResponse;
import com.finflow.modules.auth.entity.FederatedIdentity;
import com.finflow.modules.auth.repository.FederatedIdentityRepository;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.RoleRepository;
import com.finflow.modules.foundation.repository.UserRepository;
import jakarta.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.ResultSetExtractor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;

@Service
public class GoogleOAuth2Service {
    private static final String GOOGLE = "GOOGLE";
    private static final int SUBJECT_LOCK = 10021;
    private static final int EMAIL_LOCK = 10022;
    private final GoogleOAuth2Properties properties;
    private final GoogleOidcClient google;
    private final GoogleAuthorizationAttempts attempts;
    private final FederatedIdentityRepository identities;
    private final UserRepository users;
    private final RoleRepository roles;
    private final PasswordEncoder passwords;
    private final AuthService auth;
    private final EntityManager entityManager;
    private final JdbcTemplate jdbc;
    private final TransactionOperations transactions;

    GoogleOAuth2Service(GoogleOAuth2Properties properties, GoogleOidcClient google, GoogleAuthorizationAttempts attempts,
                        FederatedIdentityRepository identities, UserRepository users, RoleRepository roles,
                        PasswordEncoder passwords, AuthService auth, EntityManager entityManager, JdbcTemplate jdbc,
                        TransactionOperations transactions) {
        this.properties = properties;
        this.google = google;
        this.attempts = attempts;
        this.identities = identities;
        this.users = users;
        this.roles = roles;
        this.passwords = passwords;
        this.auth = auth;
        this.entityManager = entityManager;
        this.jdbc = jdbc;
        this.transactions = transactions;
    }

    public Start start() {
        requireAvailable();
        var attempt = attempts.start();
        URI location = UriComponentsBuilder.fromUriString("https://accounts.google.com/o/oauth2/v2/auth")
                .queryParam("response_type", "code")
                .queryParam("client_id", "{client}")
                .queryParam("redirect_uri", "{redirect}")
                .queryParam("scope", "{scope}")
                .queryParam("state", attempt.state())
                .queryParam("nonce", attempt.nonce())
                .queryParam("code_challenge", attempt.challenge())
                .queryParam("code_challenge_method", "S256")
                .encode().buildAndExpand(Map.of("client", properties.clientId(), "redirect", properties.redirectUri(),
                        "scope", "openid email profile")).toUri();
        return new Start(location, attempt.browser(), GoogleAuthorizationAttempts.TTL);
    }

    public CallbackResult callback(OAuth2CallbackRequest request, String browser, String ipAddress, String userAgent) {
        requireAvailable();
        var proof = attempts.consume(request.state(), browser);
        var profile = google.exchange(request.code(), proof.verifier(), proof.nonce());
        // Provider I/O is outside the transaction; no account lock is held across network calls.
        return transactions.execute(tx -> signInOrRegister(profile, ipAddress, userAgent));
    }

    private CallbackResult signInOrRegister(GoogleOidcClient.Profile profile, String ipAddress, String userAgent) {
        lock(SUBJECT_LOCK, profile.subject());
        var identity = identities.findByProviderAndProviderSubjectId(GOOGLE, profile.subject());
        if (identity.isPresent()) {
            User user = lockUser(identity.get().getUserId());
            return new SignedIn(auth.authenticateAfterPrimaryProof(user, ipAddress, userAgent));
        }

        // Randomized encryption does not provide plaintext-email uniqueness. Serialize Google
        // provisioning/linking by normalized email and never choose between ambiguous matches.
        lock(EMAIL_LOCK, profile.email());
        var matches = users.findAll().stream().filter(u -> profile.email().equalsIgnoreCase(u.getEmail())).limit(2).toList();
        if (matches.size() > 1) {
            throw GoogleSignInException.linkDenied();
        }
        if (!matches.isEmpty()) {
            User user = lockUser(matches.get(0).getId());
            if (!profile.email().equalsIgnoreCase(user.getEmail())) {
                throw GoogleSignInException.linkDenied();
            }
            if ("ACTIVE".equalsIgnoreCase(user.getStatus())) {
                if (!profile.emailAuthoritative()) {
                    throw GoogleSignInException.linkDenied();
                }
                link(user, profile);
            }
            return new SignedIn(auth.authenticateAfterPrimaryProof(user, ipAddress, userAgent));
        }

        var role = roles.findByName("END_USER").orElseThrow(GoogleSignInException::unavailable);
        User user = new User();
        user.setEmail(profile.email());
        user.setFirstName(profile.firstName());
        user.setLastName(profile.lastName());
        user.setPasswordHash(passwords.encode(GoogleAuthorizationAttempts.randomToken()));
        user.setStatus("PENDING_APPROVAL");
        user.getRoles().add(role);
        link(users.saveAndFlush(user), profile);
        return new Registered(new RegistrationResponse());
    }

    private User lockUser(UUID id) {
        User user = users.findByIdForUpdate(id).orElseThrow(GoogleSignInException::linkDenied);
        entityManager.refresh(user);
        return user;
    }

    private void link(User user, GoogleOidcClient.Profile profile) {
        identities.saveAndFlush(new FederatedIdentity(user.getId(), GOOGLE, profile.subject(), profile.email()));
    }

    private void lock(int namespace, String identifier) {
        int fingerprint = ByteBuffer.wrap(GoogleAuthorizationAttempts.digest(identifier)).getInt();
        jdbc.query("select pg_advisory_xact_lock(?, ?)", (ResultSetExtractor<Void>) rows -> null, namespace, fingerprint);
    }

    private void requireAvailable() {
        if (!properties.available()) {
            throw GoogleSignInException.unavailable();
        }
    }

    public record Start(URI location, String browserBinding, Duration ttl) {
        @Override public String toString() { return "Start[redacted]"; }
    }

    public sealed interface CallbackResult permits SignedIn, Registered {}
    public record SignedIn(LoginResponse response) implements CallbackResult {}
    public record Registered(RegistrationResponse response) implements CallbackResult {}
}
