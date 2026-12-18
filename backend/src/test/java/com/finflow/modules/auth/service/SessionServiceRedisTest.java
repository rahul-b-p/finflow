package com.finflow.modules.auth.service;

import com.finflow.config.JwtProperties;
import com.finflow.core.exception.InvalidCredentialsException;
import com.finflow.core.exception.RbacProblemException;
import com.finflow.core.exception.RbacProblemException.Code;
import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.dto.response.TokenResponse;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import com.finflow.modules.rbac.security.RbacReferenceResolver;
import com.finflow.modules.rbac.security.RbacReferenceResolver.Purpose;
import org.apache.commons.codec.digest.DigestUtils;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

// Run against a disposable local Redis 7 instance; tests use unique account IDs.
@EnabledIfEnvironmentVariable(named = "FINFLOW_SESSION_TEST_REDIS_PORT", matches = "[0-9]+")
class SessionServiceRedisTest {

    private static LettuceConnectionFactory connections;
    private static StringRedisTemplate redis;

    private final IdObfuscationService ids = new IdObfuscationService();
    private final JwtProperties properties = new JwtProperties();
    private final JwtTokenProvider jwt = new JwtTokenProvider(properties);
    private final UserRepository users = mock(UserRepository.class);
    private final UUID account = UUID.randomUUID();
    private SessionService sessions;

    @BeforeAll
    static void connect() {
        int port = Integer.parseInt(System.getenv("FINFLOW_SESSION_TEST_REDIS_PORT"));
        connections = new LettuceConnectionFactory(new RedisStandaloneConfiguration("127.0.0.1", port));
        connections.afterPropertiesSet();
        redis = new StringRedisTemplate(connections);
    }

    @AfterAll
    static void close() {
        connections.destroy();
    }

    @BeforeEach
    void setUp() {
        sessions = new SessionService(redis, Jackson2ObjectMapperBuilder.json().build(), ids, properties, jwt, users);
        when(users.findById(account)).thenReturn(Optional.of(activeUser()));
    }

    @Test
    void concurrentRotationPublishesOnePairAndGraceExpires() throws Exception {
        var original = create(account);
        String oldHash = DigestUtils.sha256Hex(original.refreshToken());
        String graceKey = "auth:refresh:grace:" + oldHash;
        String userKey = "auth:user_sessions:" + account;
        redis.expire(userKey, Duration.ofMinutes(1));

        var start = new CountDownLatch(1);
        TokenResponse rotated;
        var pool = Executors.newFixedThreadPool(6);
        try {
            var requests = new ArrayList<Future<TokenResponse>>();
            for (int i = 0; i < 6; i++) {
                requests.add(pool.submit(() -> {
                    if (!start.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Start timed out");
                    return refresh(original.refreshToken());
                }));
            }
            start.countDown();
            rotated = requests.get(0).get(10, TimeUnit.SECONDS);
            for (var request : requests) assertThat(request.get(10, TimeUnit.SECONDS)).isEqualTo(rotated);
        } finally {
            pool.shutdownNow();
        }
        assertThat(rotated.refreshToken()).isNotEqualTo(original.refreshToken());
        assertThat(rotated.accessToken()).isNotBlank();
        assertThat(jwt.getSessionIdFromToken(rotated.accessToken())).isEqualTo(original.sessionId());
        assertThat(ids.deobfuscate(jwt.getClaims(rotated.accessToken()).getSubject(), original.sessionEncryptionKey()))
                .isEqualTo(account);
        assertThat(sessions.getSessionEncryptionKey(original.sessionId())).isEqualTo(original.sessionEncryptionKey());
        assertThat(redis.hasKey("auth:refresh:" + oldHash)).isFalse();
        assertThat(redis.getExpire(userKey, TimeUnit.MINUTES)).isGreaterThan(1);
        assertThat(redis.getExpire(graceKey, TimeUnit.MILLISECONDS)).isBetween(13_000L, 15_000L);
        assertThat(refresh(original.refreshToken())).isEqualTo(rotated);

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(16);
        while (Boolean.TRUE.equals(redis.hasKey(graceKey)) && System.nanoTime() < deadline) Thread.sleep(50);
        assertThat(redis.hasKey(graceKey)).isFalse();
        reject(original.refreshToken());
        assertThat(refresh(rotated.refreshToken()).refreshToken()).isNotEqualTo(rotated.refreshToken());
    }

    @Test
    void graceDoesNotReturnAnAlreadyRotatedReplacement() {
        var original = create(account);
        var first = refresh(original.refreshToken());
        var second = refresh(first.refreshToken());

        reject(original.refreshToken());
        assertThat(refresh(first.refreshToken())).isEqualTo(second);
    }

    @Test
    void logoutDeletesBothDevicesAndRejectsLiveAndGraceCredentials() {
        var first = create(account);
        var second = create(account);
        UUID otherAccount = UUID.randomUUID();
        when(users.findById(otherAccount)).thenReturn(Optional.of(activeUser()));
        var other = create(otherAccount);
        var rotated = refresh(first.refreshToken());

        sessions.logout(account, second.sessionId());
        sessions.updateActivity(first.sessionId());

        assertThat(redis.hasKey("auth:user_sessions:" + account)).isFalse();
        assertThat(redis.hasKey("auth:session:" + first.sessionId())).isFalse();
        assertThat(redis.hasKey("auth:session:" + second.sessionId())).isFalse();
        assertThat(sessions.getSession(jwt.getSessionIdFromToken(rotated.accessToken()))).isEmpty();
        assertThat(sessions.getSession(second.sessionId())).isEmpty();
        assertThat(sessions.getSession(other.sessionId())).isPresent();
        reject(first.refreshToken());
        reject(rotated.refreshToken());
        reject(second.refreshToken());
        assertThatThrownBy(() -> sessions.logout(account, second.sessionId())).isInstanceOf(InvalidCredentialsException.class);
    }

    @Test
    void logoutWinsAgainstRefreshThatAlreadyReadItsSessionSnapshot() throws Exception {
        var original = create(account);
        var snapshotRead = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        when(users.findById(account)).thenAnswer(call -> {
            snapshotRead.countDown();
            if (!resume.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Refresh timed out");
            return Optional.of(activeUser());
        });

        var pool = Executors.newSingleThreadExecutor();
        try {
            var pending = pool.submit(() -> refresh(original.refreshToken()));
            try {
                assertThat(snapshotRead.await(5, TimeUnit.SECONDS)).isTrue();
                sessions.logout(account, original.sessionId());
            } finally {
                resume.countDown();
            }
            assertThatThrownBy(() -> pending.get(5, TimeUnit.SECONDS))
                    .isInstanceOf(ExecutionException.class).hasCauseInstanceOf(InvalidCredentialsException.class);
        } finally {
            pool.shutdownNow();
        }
        assertThat(sessions.getSession(original.sessionId())).isEmpty();
        reject(original.refreshToken());
    }

    @Test
    void anExpiredRefreshIndexAndAnInactiveAccountAreRejected() {
        var expired = create(account);
        redis.delete("auth:refresh:" + DigestUtils.sha256Hex(expired.refreshToken()));
        reject(expired.refreshToken());

        var inactive = activeUser();
        inactive.setStatus("SUSPENDED");
        when(users.findById(account)).thenReturn(Optional.of(inactive));
        reject(create(account).refreshToken());
    }

    @Test
    void activityDoesNotExtendTheSessionPastItsRefreshLifetime() {
        var original = create(account);
        String key = "auth:session:" + original.sessionId();
        redis.expire(key, Duration.ofMinutes(1));
        sessions.updateActivity(original.sessionId());
        assertThat(redis.getExpire(key, TimeUnit.MILLISECONDS)).isBetween(1L, 60_000L);
    }

    @Test
    void referenceDecodeResetsAcrossPurposesAndThirdFailureRevokesAccessAndRefresh() {
        var original = sessions.createSession(account, "ACTIVE", List.of(), null, null);
        var rotated = refresh(original.refreshToken());
        String key = "auth:session:" + original.sessionId();
        redis.expire(key, Duration.ofMinutes(1));
        var before = sessions.getSession(original.sessionId()).orElseThrow();
        var resolver = new RbacReferenceResolver(ids, sessions);
        authenticate(original);
        try {
            UUID target = UUID.randomUUID();
            String accountRef = resolver.encode(target, Purpose.ACCOUNT);
            String requestRef = resolver.encode(target, Purpose.REQUEST);
            assertThat(decodeOutcome(resolver, accountRef, Purpose.REQUEST)).isEqualTo(Code.ID_DECRYPTION_FAILED);
            assertThat(decodeOutcome(resolver, "malformed", Purpose.ACCOUNT)).isEqualTo(Code.ID_DECRYPTION_FAILED);
            assertThat(resolver.decode(requestRef, Purpose.REQUEST)).isEqualTo(target);
            // The target is distinct from the caller; record scope is decided after this successful decode.
            var reset = sessions.getSession(original.sessionId()).orElseThrow();
            assertThat(reset.getDecryptionFailures()).isZero();
            assertThat(reset.getRoles()).isEmpty();
            assertThat(reset.getLastActivityAt()).isEqualTo(before.getLastActivityAt());
            assertThat(redis.getExpire(key, TimeUnit.MILLISECONDS)).isBetween(1L, 60_000L);
            assertThat(decodeOutcome(resolver, "malformed", Purpose.ACCOUNT)).isEqualTo(Code.ID_DECRYPTION_FAILED);
            assertThat(decodeOutcome(resolver, "malformed", Purpose.ACCOUNT)).isEqualTo(Code.ID_DECRYPTION_FAILED);
            assertThat(decodeOutcome(resolver, "malformed", Purpose.ACCOUNT)).isEqualTo(Code.INVALID_CREDENTIALS);
            assertThat(decodeOutcome(resolver, accountRef, Purpose.ACCOUNT)).isEqualTo(Code.INVALID_CREDENTIALS);
        } finally {
            SecurityContextHolder.clearContext();
        }
        assertThat(sessions.getSession(original.sessionId())).isEmpty();
        assertThat(redis.opsForSet().isMember("auth:user_sessions:" + account, original.sessionId())).isFalse();
        reject(original.refreshToken());
        reject(rotated.refreshToken());
    }

    @Test
    void concurrentFailuresCannotLoseIncrementsOrResurrectARevokedSession() throws Exception {
        var original = create(account);
        var resolver = new RbacReferenceResolver(ids, sessions);
        var start = new CountDownLatch(1);
        var pool = Executors.newFixedThreadPool(6);
        try {
            var requests = new ArrayList<Future<Code>>();
            for (int i = 0; i < 6; i++) {
                requests.add(pool.submit(() -> {
                    authenticate(original);
                    try {
                        if (!start.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Start timed out");
                        return decodeOutcome(resolver, "malformed", Purpose.REQUEST);
                    } finally {
                        SecurityContextHolder.clearContext();
                    }
                }));
            }
            start.countDown();
            var results = new ArrayList<Code>();
            for (var request : requests) results.add(request.get(10, TimeUnit.SECONDS));
            assertThat(results).containsExactlyInAnyOrder(Code.ID_DECRYPTION_FAILED, Code.ID_DECRYPTION_FAILED,
                    Code.INVALID_CREDENTIALS, Code.INVALID_CREDENTIALS, Code.INVALID_CREDENTIALS, Code.INVALID_CREDENTIALS);
        } finally {
            pool.shutdownNow();
        }
        assertThat(sessions.recordReferenceDecode(original.sessionId(), account, original.sessionEncryptionKey(), true)).isFalse();
        assertThat(sessions.getSession(original.sessionId())).isEmpty();
    }

    @Test
    void missingGenerationDefaultsToInitialAndStaleCleanupPreservesNewerSessions() {
        var legacy = create(account);
        String legacyKey = "auth:session:" + legacy.sessionId();
        String legacyJson = redis.opsForValue().get(legacyKey).replace(",\"authGeneration\":1", "");
        redis.opsForValue().set(legacyKey, legacyJson, Duration.ofMinutes(5));
        assertThat(sessions.getSession(legacy.sessionId())).isPresent();

        var bumped = activeUser();
        bumped.setAuthGeneration(2L);
        when(users.findById(account)).thenReturn(Optional.of(bumped));
        assertThat(sessions.getSession(legacy.sessionId())).isEmpty();
        reject(legacy.refreshToken());

        var fresh = sessions.createSession(account, "ACTIVE", List.of("END_USER"), null, null, 2L);
        sessions.revokeStaleSessions(account, 2L);
        assertThat(sessions.getSession(legacy.sessionId())).isEmpty();
        assertThat(sessions.getSession(fresh.sessionId())).isPresent();
    }

    private void authenticate(SessionService.SessionCreationResult session) {
        var principal = new UserPrincipal(account, "user@example.test", session.sessionId(), List.of());
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()));
    }

    private static Code decodeOutcome(RbacReferenceResolver resolver, String reference, Purpose purpose) {
        try {
            resolver.decode(reference, purpose);
            throw new AssertionError("Expected decode failure");
        } catch (RbacProblemException ex) {
            return ex.getCode();
        }
    }

    private SessionService.SessionCreationResult create(UUID userId) {
        return sessions.createSession(userId, "ACTIVE", List.of("END_USER"), null, null);
    }

    private TokenResponse refresh(String token) {
        return sessions.rotateRefreshToken(token, "192.0.2.10", "FinFlow test");
    }

    private void reject(String token) {
        assertThatThrownBy(() -> refresh(token)).isInstanceOf(InvalidCredentialsException.class);
    }

    private User activeUser() {
        var user = new User();
        user.setStatus("ACTIVE");
        user.setEmail("user@example.test");
        return user;
    }
}
