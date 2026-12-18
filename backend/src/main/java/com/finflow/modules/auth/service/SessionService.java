package com.finflow.modules.auth.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.config.JwtProperties;
import com.finflow.core.exception.IdDecryptionException;
import com.finflow.core.exception.InvalidCredentialsException;
import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.dto.response.TokenResponse;
import com.finflow.modules.auth.service.AuthenticationPolicyReader.EffectivePolicy;
import com.finflow.modules.auth.service.AuthenticationPolicyReader.TwoFactorPolicyMode;
import com.finflow.modules.foundation.repository.UserRepository;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Manages the Redis-backed lifetime of access, refresh and grace credentials. */
@Service
public class SessionService {

    private static final String SESSION_PREFIX = "auth:session:";
    private static final String REFRESH_PREFIX = "auth:refresh:";
    private static final String REFRESH_GRACE_PREFIX = "auth:refresh:grace:";
    private static final String USER_SESSIONS_PREFIX = "auth:user_sessions:";

    private static final Duration GRACE_WINDOW = Duration.ofSeconds(15);
    private static final int MAX_DECRYPTION_FAILURES = 3;
    private static final int MAX_WRITE_ATTEMPTS = 8;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final RedisScript<Long> CREATE = RedisScript.of("""
            redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[4])
            redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[4])
            redis.call('SADD', KEYS[3], ARGV[3])
            local cur = redis.call('PTTL', KEYS[3])
            local req = tonumber(ARGV[4])
            if cur < req then redis.call('PEXPIRE', KEYS[3], req) end
            return 1
            """, Long.class);

    private static final RedisScript<String> READ_SESSION = RedisScript.of("""
            local raw = redis.call('GET', KEYS[1])
            if not raw then return nil end
            local session = cjson.decode(raw)
            if session.sessionId ~= ARGV[2] or type(session.userId) ~= 'string'
                or redis.call('SISMEMBER', ARGV[1] .. session.userId, ARGV[2]) == 0 then return nil end
            return raw
            """, String.class);

    // Compare both snapshots before publishing the exact response for retries. Logout deletes the
    // authoritative session key, so neither rotation nor activity writes can bring it back.
    private static final RedisScript<Long> ROTATE = RedisScript.of("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] or redis.call('GET', KEYS[2]) ~= ARGV[2]
                or redis.call('SISMEMBER', KEYS[5], ARGV[6]) == 0 then return 0 end
            redis.call('SET', KEYS[2], ARGV[3], 'PX', ARGV[7])
            redis.call('SET', KEYS[3], ARGV[4], 'PX', ARGV[7])
            redis.call('SET', KEYS[4], ARGV[5], 'PX', ARGV[8])
            local cur = redis.call('PTTL', KEYS[5])
            local req = tonumber(ARGV[7])
            if cur < req then redis.call('PEXPIRE', KEYS[5], req) end
            redis.call('DEL', KEYS[1])
            return 1
            """, Long.class);

    private static final RedisScript<String> READ_GRACE = RedisScript.of("""
            local raw = redis.call('GET', KEYS[1])
            if not raw then return nil end
            local grace = cjson.decode(raw)
            if type(grace.sessionId) ~= 'string' or type(grace.replacementHash) ~= 'string' then return nil end
            local sessionRaw = redis.call('GET', ARGV[1] .. grace.sessionId)
            local replacementRaw = redis.call('GET', ARGV[2] .. grace.replacementHash)
            if not sessionRaw or not replacementRaw then return nil end
            local session = cjson.decode(sessionRaw)
            local replacement = cjson.decode(replacementRaw)
            local sessionGen = tonumber(session.authGeneration) or 1
            local graceGen = tonumber(grace.authGeneration) or 1
            if session.sessionId ~= grace.sessionId or session.userStatus ~= 'ACTIVE'
                or sessionGen ~= graceGen
                or replacement.sessionId ~= grace.sessionId or replacement.userId ~= session.userId
                or redis.call('SISMEMBER', ARGV[3] .. session.userId, grace.sessionId) == 0 then return nil end
            return raw
            """, String.class);

    private static final RedisScript<Long> UPDATE_IF_CURRENT = RedisScript.of("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            redis.call('SET', KEYS[1], ARGV[2], 'KEEPTTL')
            return 1
            """, Long.class);

    private static final RedisScript<Long> REVOKE_SESSION = RedisScript.of("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            redis.call('DEL', KEYS[1])
            redis.call('SREM', KEYS[2], ARGV[2])
            return 1
            """, Long.class);

    // The outcome is committed only for the same live session/key used for decryption.
    private static final RedisScript<Long> RECORD_REFERENCE_DECODE = RedisScript.of("""
            local raw = redis.call('GET', KEYS[1])
            if not raw then return 0 end
            local session = cjson.decode(raw)
            if session.sessionId ~= ARGV[1] or session.userId ~= ARGV[2]
                or session.sessionEncryptionKey ~= ARGV[3] or type(session.userStatus) ~= 'string'
                or string.upper(session.userStatus) ~= 'ACTIVE'
                or redis.call('SISMEMBER', KEYS[2], ARGV[1]) == 0 then return 0 end
            local failures = session.decryptionFailures or 0
            if ARGV[4] == 'reset' then
                if failures == 0 then return 1 end
                failures = 0
            else
                failures = failures + 1
                if failures >= tonumber(ARGV[5]) then
                    redis.call('DEL', KEYS[1])
                    redis.call('SREM', KEYS[2], ARGV[1])
                    return 0
                end
            end
            -- Keep the original JSON: cjson re-encoding loses empty arrays and timestamp precision.
            local updated, changed = string.gsub(raw, '("decryptionFailures"%s*:%s*)%d+', function(field)
                return field .. tostring(failures)
            end)
            if changed ~= 1 then return redis.error_reply('Invalid reference counter state') end
            redis.call('SET', KEYS[1], updated, 'KEEPTTL')
            return 1
            """, Long.class);

    // Active and grace indexes are only usable with a live session; stale indexes expire by TTL.
    private static final RedisScript<Long> REVOKE_ACCOUNT = RedisScript.of("""
            if ARGV[2] ~= '' and (redis.call('SISMEMBER', KEYS[1], ARGV[2]) == 0
                or redis.call('EXISTS', ARGV[1] .. ARGV[2]) == 0) then return 0 end
            for _, sessionId in ipairs(redis.call('SMEMBERS', KEYS[1])) do
                redis.call('DEL', ARGV[1] .. sessionId)
            end
            redis.call('DEL', KEYS[1])
            return 1
            """, Long.class);

    // Best-effort cleanup of stale-generation sessions without touching newer-generation sessions.
    private static final RedisScript<Long> REVOKE_STALE_SESSIONS = RedisScript.of("""
            local minGen = tonumber(ARGV[2])
            for _, sessionId in ipairs(redis.call('SMEMBERS', KEYS[1])) do
                local key = ARGV[1] .. sessionId
                local raw = redis.call('GET', key)
                if not raw then
                    redis.call('SREM', KEYS[1], sessionId)
                else
                    local ok, session = pcall(cjson.decode, raw)
                    local gen = ok and type(session) == 'table' and tonumber(session.authGeneration) or 1
                    if not ok or gen < minGen then
                        redis.call('DEL', key)
                        redis.call('SREM', KEYS[1], sessionId)
                    end
                end
            end
            return 1
            """, Long.class);

    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;
    private final IdObfuscationService idObfuscationService;
    private final JwtProperties jwtProperties;
    private final JwtTokenProvider jwtTokenProvider;
    private final UserRepository users;
    private final AuthenticationPolicyReader policyReader;

    public SessionService(StringRedisTemplate redisTemplate, ObjectMapper objectMapper,
                          IdObfuscationService idObfuscationService, JwtProperties jwtProperties,
                          JwtTokenProvider jwtTokenProvider, UserRepository users) {
        this(redisTemplate, objectMapper, idObfuscationService, jwtProperties, jwtTokenProvider, users,
                defaultPolicyReader(jwtProperties));
    }

    @Autowired
    public SessionService(StringRedisTemplate redisTemplate, ObjectMapper objectMapper,
                          IdObfuscationService idObfuscationService, JwtProperties jwtProperties,
                          JwtTokenProvider jwtTokenProvider, UserRepository users,
                          AuthenticationPolicyReader policyReader) {
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
        this.idObfuscationService = idObfuscationService;
        this.jwtProperties = jwtProperties;
        this.jwtTokenProvider = jwtTokenProvider;
        this.users = users;
        this.policyReader = policyReader;
    }

    public record SessionCreationResult(String sessionId, String refreshToken, String sessionEncryptionKey) {}

    public record ConfiguredSessionResult(String sessionId, String refreshToken, String sessionEncryptionKey, int expiresInSeconds) {}

    private record GraceRecord(String sessionId, String replacementHash, UUID userId, Long authGeneration, TokenResponse response) {}

    public SessionCreationResult createSession(UUID userId, String userStatus, List<String> roles,
                                               String ipAddress, String userAgent) {
        return createSession(userId, userStatus, roles, ipAddress, userAgent, 1L);
    }

    public SessionCreationResult createSession(UUID userId, String userStatus, List<String> roles,
                                               String ipAddress, String userAgent, long authGeneration) {
        var created = createConfiguredSession(userId, userStatus, roles, ipAddress, userAgent,
                authGeneration, false, defaultPolicy(jwtProperties));
        return new SessionCreationResult(created.sessionId(), created.refreshToken(), created.sessionEncryptionKey());
    }

    public ConfiguredSessionResult createConfiguredSession(UUID userId, String userStatus, List<String> roles,
                                                           String ipAddress, String userAgent, long authGeneration,
                                                           boolean mfaVerified, EffectivePolicy policy) {
        Instant now = Instant.now();
        Instant deadline = policy.saved() ? now.plus(Duration.ofMinutes(policy.sessionLifetimeMinutes())) : null;
        long sessionTtlMs = policy.saved()
                ? Duration.ofMinutes(policy.sessionLifetimeMinutes()).toMillis()
                : jwtProperties.getRefreshExpirationMs();
        long accessExpMs = Math.min(jwtProperties.getExpirationMs(), sessionTtlMs);

        String sessionId = UUID.randomUUID().toString();
        String encryptionKey = idObfuscationService.generateSessionKey();
        String refreshToken = generateRefreshToken();
        var session = new SessionData(sessionId, userId, encryptionKey, userStatus, roles, ipAddress, userAgent, authGeneration);
        session.setCreatedAt(now);
        session.setLastActivityAt(now);
        session.setExpiresAt(deadline);
        session.setMfaVerified(mfaVerified);
        session.setPolicyGeneration(policy.enforcementGeneration());
        redisTemplate.execute(CREATE, List.of(SESSION_PREFIX + sessionId, REFRESH_PREFIX + hashToken(refreshToken),
                        USER_SESSIONS_PREFIX + userId), write(session), newRefreshIndex(session), sessionId,
                Long.toString(sessionTtlMs));
        return new ConfiguredSessionResult(sessionId, refreshToken, encryptionKey, (int) Math.max(1L, accessExpMs / 1000L));
    }

    public Optional<SessionData> getSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return Optional.empty();
        }
        return read(readSessionState(sessionId), SessionData.class).filter(this::isLiveEligible);
    }

    public Optional<SessionData> getReferenceSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) return Optional.empty();
        String raw = readSessionState(sessionId);
        if (raw == null) return Optional.empty();
        try {
            SessionData session = objectMapper.readValue(raw, SessionData.class);
            return isLiveEligible(session) ? Optional.of(session) : Optional.empty();
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Invalid session state");
        }
    }

    private boolean isLiveEligible(SessionData session) {
        if (session == null || session.getUserId() == null || !"ACTIVE".equalsIgnoreCase(session.getUserStatus())) {
            return false;
        }
        if (session.getExpiresAt() != null && !Instant.now().isBefore(session.getExpiresAt())) {
            return false;
        }
        EffectivePolicy policy = policyReader.readPolicy();
        if (!isPolicyEligible(session, policy)) {
            return false;
        }
        return users.findById(session.getUserId())
                .filter(account -> "ACTIVE".equalsIgnoreCase(account.getStatus())
                        && account.getAuthGeneration() == session.effectiveAuthGeneration())
                .isPresent();
    }

    private static boolean isPolicyEligible(SessionData session, EffectivePolicy policy) {
        if (session.effectiveMfaVerified()) {
            return true;
        }
        if (policy.twoFactorMode() == TwoFactorPolicyMode.REQUIRED) {
            return false;
        }
        return session.effectivePolicyGeneration() >= policy.enforcementGeneration();
    }

    private static AuthenticationPolicyReader defaultPolicyReader(JwtProperties jwtProperties) {
        return () -> defaultPolicy(jwtProperties);
    }

    private static EffectivePolicy defaultPolicy(JwtProperties jwtProperties) {
        long ms = jwtProperties.getRefreshExpirationMs();
        Integer mins = (ms > 0 && ms % 60_000L == 0L && ms / 60_000L <= Integer.MAX_VALUE) ? (int) (ms / 60_000L) : null;
        return new EffectivePolicy(false, TwoFactorPolicyMode.OPTIONAL, mins, 1L, 0L);
    }

    private String readSessionState(String sessionId) {
        return redisTemplate.execute(READ_SESSION, List.of(SESSION_PREFIX + sessionId),
                USER_SESSIONS_PREFIX, sessionId);
    }

    /** Atomically records a decode outcome; false means the session is no longer usable. */
    public boolean recordReferenceDecode(String sessionId, UUID userId, String sessionEncryptionKey, boolean success) {
        Long result = redisTemplate.execute(RECORD_REFERENCE_DECODE,
                List.of(SESSION_PREFIX + sessionId, USER_SESSIONS_PREFIX + userId),
                sessionId, userId.toString(), sessionEncryptionKey, success ? "reset" : "increment",
                Integer.toString(MAX_DECRYPTION_FAILURES));
        if (result == null) throw new IllegalStateException("No session update result");
        return applied(result);
    }

    public void updateActivity(String sessionId) {
        String key = SESSION_PREFIX + sessionId;
        String raw = value(key);
        read(raw, SessionData.class).ifPresent(session -> {
            session.setLastActivityAt(Instant.now());
            redisTemplate.execute(UPDATE_IF_CURRENT, List.of(key), raw, write(session));
        });
    }

    public void incrementDecryptionFailures(String sessionId) {
        String key = SESSION_PREFIX + sessionId;
        for (int attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
            String raw = value(key);
            var existing = read(raw, SessionData.class);
            if (existing.isEmpty()) return;
            SessionData session = existing.get();
            int failures = session.getDecryptionFailures() + 1;
            if (failures >= MAX_DECRYPTION_FAILURES) {
                if (deleteSession(session, raw)) {
                    throw new InvalidCredentialsException(
                            "Session terminated due to excessive decryption failures. Re-authentication required.");
                }
            } else {
                session.setDecryptionFailures(failures);
                if (applied(redisTemplate.execute(UPDATE_IF_CURRENT, List.of(key), raw, write(session)))) return;
            }
        }
    }

    public String getSessionEncryptionKey(String sessionId) {
        return getSession(sessionId).map(SessionData::getSessionEncryptionKey)
                .orElseThrow(() -> new IdDecryptionException("Active session not found or expired for ID de-obfuscation"));
    }

    public TokenResponse rotateRefreshToken(String refreshToken, String ipAddress, String userAgent) {
        if (refreshToken == null || !refreshToken.matches("ff_ref_[0-9a-f]{48}")) {
            throw invalidRefresh();
        }
        String hash = hashToken(refreshToken);
        String refreshKey = REFRESH_PREFIX + hash;
        String graceKey = REFRESH_GRACE_PREFIX + hash;

        for (int attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
            String refreshRaw = value(refreshKey);
            if (refreshRaw == null) {
                return readGrace(graceKey);
            }
            var refresh = read(refreshRaw, RefreshTokenData.class).orElseThrow(SessionService::invalidRefresh);
            String sessionKey = SESSION_PREFIX + refresh.getSessionId();
            String sessionRaw = value(sessionKey);
            var session = read(sessionRaw, SessionData.class)
                    .filter(data -> "ACTIVE".equals(data.getUserStatus()) && data.getUserId() != null
                            && data.getUserId().equals(refresh.getUserId())
                            && refresh.getSessionId() != null && refresh.getSessionId().equals(data.getSessionId()))
                    .orElseThrow(SessionService::invalidRefresh);
            var user = users.findById(session.getUserId())
                    .filter(account -> "ACTIVE".equalsIgnoreCase(account.getStatus())
                            && account.getAuthGeneration() == session.effectiveAuthGeneration())
                    .orElseThrow(SessionService::invalidRefresh);
            EffectivePolicy policy = policyReader.readPolicy();
            if (!isPolicyEligible(session, policy)) {
                throw invalidRefresh();
            }

            Instant now = Instant.now();
            long sessionTtlMs;
            long accessExpMs;
            if (session.getExpiresAt() != null) {
                long remainingMs = session.getExpiresAt().toEpochMilli() - now.toEpochMilli();
                if (remainingMs <= 0L) {
                    throw invalidRefresh();
                }
                sessionTtlMs = remainingMs;
                accessExpMs = Math.min(jwtProperties.getExpirationMs(), remainingMs);
            } else {
                sessionTtlMs = jwtProperties.getRefreshExpirationMs();
                accessExpMs = jwtProperties.getExpirationMs();
            }
            long graceTtlMs = Math.min(GRACE_WINDOW.toMillis(), accessExpMs);
            int expiresInSeconds = (int) Math.max(1L, accessExpMs / 1000L);

            String replacement = generateRefreshToken();
            String replacementHash = hashToken(replacement);
            String subject = idObfuscationService.obfuscate(session.getUserId(), session.getSessionEncryptionKey());
            String accessToken = jwtTokenProvider.generateAccessToken(subject, user.getEmail(), session.getRoles(),
                    session.getSessionId(), accessExpMs);
            var response = new TokenResponse(accessToken, replacement, "Bearer", expiresInSeconds);
            session.setLastActivityAt(now);
            session.setIpAddress(ipAddress);
            session.setUserAgent(userAgent);

            if (applied(redisTemplate.execute(ROTATE, List.of(refreshKey, sessionKey, REFRESH_PREFIX + replacementHash,
                            graceKey, USER_SESSIONS_PREFIX + session.getUserId()), refreshRaw, sessionRaw, write(session),
                    newRefreshIndex(session), write(new GraceRecord(session.getSessionId(), replacementHash,
                            session.getUserId(), session.effectiveAuthGeneration(), response)),
                    session.getSessionId(), Long.toString(sessionTtlMs), Long.toString(graceTtlMs)))) {
                return response;
            }
        }
        return readGrace(graceKey);
    }

    private TokenResponse readGrace(String graceKey) {
        String raw = redisTemplate.execute(READ_GRACE, List.of(graceKey), SESSION_PREFIX, REFRESH_PREFIX, USER_SESSIONS_PREFIX);
        var grace = read(raw, GraceRecord.class).orElseThrow(SessionService::invalidRefresh);
        long generation = grace.authGeneration() != null ? grace.authGeneration() : 1L;
        var liveSession = getSession(grace.sessionId()).orElseThrow(SessionService::invalidRefresh);
        if (liveSession.effectiveAuthGeneration() != generation) {
            throw invalidRefresh();
        }
        if (grace.userId() != null && !grace.userId().equals(liveSession.getUserId())) {
            throw invalidRefresh();
        }
        TokenResponse stored = grace.response();
        if (liveSession.getExpiresAt() != null) {
            long remainingMs = liveSession.getExpiresAt().toEpochMilli() - Instant.now().toEpochMilli();
            if (remainingMs <= 0L) {
                throw invalidRefresh();
            }
            long cappedSeconds = Math.min(stored.expiresIn(), Math.max(1L, remainingMs / 1000L));
            return new TokenResponse(stored.accessToken(), stored.refreshToken(), stored.tokenType(), cappedSeconds);
        }
        return stored;
    }

    public void revokeSession(String sessionId) {
        if (sessionId == null) return;
        for (int attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
            String raw = value(SESSION_PREFIX + sessionId);
            var session = read(raw, SessionData.class);
            if (session.isEmpty() || deleteSession(session.get(), raw)) return;
        }
    }

    private boolean deleteSession(SessionData session, String expected) {
        return applied(redisTemplate.execute(REVOKE_SESSION,
                List.of(SESSION_PREFIX + session.getSessionId(), USER_SESSIONS_PREFIX + session.getUserId()),
                expected, session.getSessionId()));
    }

    public void revokeUserSessions(UUID userId) {
        if (userId != null) {
            redisTemplate.execute(REVOKE_ACCOUNT, List.of(USER_SESSIONS_PREFIX + userId), SESSION_PREFIX, "");
        }
    }

    /** Removes only sessions older than {@code minValidGeneration}; safe if a reinstatement sign-in already occurred. */
    public void revokeStaleSessions(UUID userId, long minValidGeneration) {
        if (userId != null && minValidGeneration > 1) {
            redisTemplate.execute(REVOKE_STALE_SESSIONS, List.of(USER_SESSIONS_PREFIX + userId),
                    SESSION_PREFIX, Long.toString(minValidGeneration));
        }
    }

    public void revokeAllUserSessions(UUID userId) {
        revokeUserSessions(userId);
    }

    public void logout(UUID userId, String sessionId) {
        if (userId == null || sessionId == null || sessionId.isBlank()
                || !applied(redisTemplate.execute(REVOKE_ACCOUNT, List.of(USER_SESSIONS_PREFIX + userId), SESSION_PREFIX, sessionId))) {
            throw new InvalidCredentialsException("An active session is required");
        }
    }

    private String value(String key) {
        return redisTemplate.opsForValue().get(key);
    }

    private <T> Optional<T> read(String json, Class<T> type) {
        if (json == null) return Optional.empty();
        try {
            return Optional.ofNullable(objectMapper.readValue(json, type));
        } catch (JsonProcessingException e) {
            return Optional.empty();
        }
    }

    private String write(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize session state");
        }
    }

    private String newRefreshIndex(SessionData session) {
        return write(new RefreshTokenData(session.getSessionId(), session.getUserId(),
                Instant.now().plusMillis(jwtProperties.getRefreshExpirationMs())));
    }

    private String refreshTtlMs() {
        return Long.toString(jwtProperties.getRefreshExpirationMs());
    }

    private static boolean applied(Long result) {
        return Long.valueOf(1).equals(result);
    }

    private static InvalidCredentialsException invalidRefresh() {
        return new InvalidCredentialsException("Invalid, expired, or revoked refresh token");
    }

    private static String generateRefreshToken() {
        byte[] randomBytes = new byte[24];
        SECURE_RANDOM.nextBytes(randomBytes);
        return "ff_ref_" + Hex.encodeHexString(randomBytes);
    }

    private static String hashToken(String token) {
        return DigestUtils.sha256Hex(token);
    }
}
