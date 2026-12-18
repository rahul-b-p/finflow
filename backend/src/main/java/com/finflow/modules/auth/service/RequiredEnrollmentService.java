package com.finflow.modules.auth.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.crypto.CryptoUtils;
import com.finflow.core.crypto.TotpUtils;
import com.finflow.core.exception.AccountNotActiveException;
import com.finflow.core.exception.BaseException;
import com.finflow.core.exception.InvalidMfaChallengeException;
import com.finflow.core.exception.InvalidOtpException;
import com.finflow.core.exception.MfaCooldownException;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.dto.response.AuthSuccessResponse;
import com.finflow.modules.auth.dto.response.RequiredEnrollmentResponse;
import com.finflow.modules.auth.entity.UserTotpCredential;
import com.finflow.modules.auth.repository.UserTotpCredentialRepository;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Service
public class RequiredEnrollmentService {

    private static final String PURPOSE = "REQUIRED_ENROLLMENT";
    private static final String ENROLL_KEY_PREFIX = "auth:mfa:enroll:";
    private static final String COOLDOWN_KEY_PREFIX = "auth:mfa:cooldown:";
    private static final String VERIFIED_STEP_PREFIX = "auth:totp:verified:";
    private static final int MAX_ATTEMPTS = 5;
    private static final int COOLDOWN_SECONDS = 300;
    private static final int REPLAY_TTL_SECONDS = 90;

    private static final DefaultRedisScript<Long> ISSUE_CONTINUATION = new DefaultRedisScript<>("""
            local cooldown = redis.call('PTTL', KEYS[1])
            if cooldown >= 0 then return math.max(1, math.ceil(cooldown / 1000)) end
            redis.call('SET', KEYS[2], ARGV[1], 'EX', tonumber(ARGV[2]))
            return 0
            """, Long.class);

    private static final DefaultRedisScript<Long> UPDATE_PROVISIONAL_SECRET = new DefaultRedisScript<>("""
            local cooldown = redis.call('PTTL', KEYS[1])
            if cooldown >= 0 then return math.max(1, math.ceil(cooldown / 1000)) end
            if redis.call('EXISTS', KEYS[2]) == 0 then return -1 end
            redis.call('SET', KEYS[2], ARGV[1], 'KEEPTTL')
            return 0
            """, Long.class);

    // Keys: [1]=cooldown, [2]=enrollKey, [3..]=replayStepKeys
    // Args: [1]=matchedStepCount ('0' when invalid), [2]=updatedStateJsonOnMiss, [3]=maxAttempts, [4]=cooldownSeconds, [5]=replayTtlSeconds
    private static final DefaultRedisScript<Long> CONSUME_OR_RECORD_FAILURE = new DefaultRedisScript<>("""
            local cooldown = redis.call('PTTL', KEYS[1])
            if cooldown >= 0 then return math.max(1, math.ceil(cooldown / 1000)) end
            local raw = redis.call('GET', KEYS[2])
            if not raw then return -1 end
            local matchedCount = tonumber(ARGV[1])
            if matchedCount == 0 then
                local state = cjson.decode(raw)
                local nextAttempts = (tonumber(state.failedAttempts) or 0) + 1
                if nextAttempts >= tonumber(ARGV[3]) then
                    redis.call('DEL', KEYS[2])
                    redis.call('SET', KEYS[1], '1', 'EX', tonumber(ARGV[4]))
                    return tonumber(ARGV[4])
                end
                state.failedAttempts = nextAttempts
                redis.call('SET', KEYS[2], cjson.encode(state), 'KEEPTTL')
                return -2
            end
            for i = 3, #KEYS do
                if redis.call('EXISTS', KEYS[i]) == 1 then return -2 end
            end
            for i = 3, #KEYS do
                redis.call('SET', KEYS[i], '1', 'EX', tonumber(ARGV[5]))
            end
            redis.call('DEL', KEYS[2])
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;
    private final ObjectMapper objectMapper;
    private final UserRepository users;
    private final UserTotpCredentialRepository credentials;
    private final TotpUtils totp;
    private final JwtTokenProvider tokens;
    private final SignInSessionService signInSessions;

    public RequiredEnrollmentService(StringRedisTemplate redis,
                                     ObjectMapper objectMapper,
                                     UserRepository users,
                                     UserTotpCredentialRepository credentials,
                                     TotpUtils totp,
                                     JwtTokenProvider tokens,
                                     SignInSessionService signInSessions) {
        this.redis = redis;
        this.objectMapper = objectMapper;
        this.users = users;
        this.credentials = credentials;
        this.totp = totp;
        this.tokens = tokens;
        this.signInSessions = signInSessions;
    }

    RequiredEnrollmentResponse issueContinuation(UUID userId, long authGeneration) {
        UUID continuationId = UUID.randomUUID();
        String token = tokens.generateMfaEnrollmentToken(continuationId);
        ContinuationState initial = new ContinuationState(
                PURPOSE,
                userId,
                authGeneration,
                Instant.now().plusSeconds(JwtTokenProvider.MFA_CHALLENGE_SECONDS),
                null,
                0);
        Long result = redis.execute(ISSUE_CONTINUATION,
                List.of(COOLDOWN_KEY_PREFIX + userId, ENROLL_KEY_PREFIX + continuationId),
                writeState(initial),
                Integer.toString(JwtTokenProvider.MFA_CHALLENGE_SECONDS));
        if (result == null) {
            throw new InvalidMfaChallengeException();
        }
        if (result > 0L) {
            throw new MfaCooldownException(result);
        }
        return new RequiredEnrollmentResponse(token, JwtTokenProvider.MFA_CHALLENGE_SECONDS);
    }

    @PreAuthorize("@jwtTokenProvider.hasMfaEnrollmentPrivilege(#enrollmentToken, 'AUTH:MFA_ENROLLMENT_SETUP')")
    @Transactional
    public URI beginSetup(String enrollmentToken) {
        UUID continuationId = tokens.getMfaEnrollmentId(enrollmentToken, JwtTokenProvider.MFA_ENROLLMENT_SETUP);
        String enrollKey = ENROLL_KEY_PREFIX + continuationId;
        ContinuationState state = readValidState(enrollKey);
        checkCooldown(state.userId());

        User user = lockAndVerifyEligibleUser(state, enrollKey);
        final String plaintextSecret;
        if (state.encryptedSecret() != null) {
            plaintextSecret = CryptoUtils.decrypt(state.encryptedSecret());
        } else {
            plaintextSecret = totp.generateSecret();
            ContinuationState updated = new ContinuationState(
                    state.purpose(),
                    state.userId(),
                    state.authGeneration(),
                    state.expiresAt(),
                    CryptoUtils.encrypt(plaintextSecret),
                    state.failedAttempts());
            Long result = redis.execute(UPDATE_PROVISIONAL_SECRET,
                    List.of(COOLDOWN_KEY_PREFIX + state.userId(), enrollKey),
                    writeState(updated));
            if (result == null || result == -1L) {
                throw new InvalidMfaChallengeException();
            }
            if (result > 0L) {
                throw new MfaCooldownException(result);
            }
        }
        return URI.create(totp.generateKeyUri(user.getEmail(), plaintextSecret, "FinFlow"));
    }

    @PreAuthorize("@jwtTokenProvider.hasMfaEnrollmentPrivilege(#enrollmentToken, 'AUTH:MFA_ENROLLMENT_CONFIRM')")
    @Transactional
    public AuthSuccessResponse confirmEnrollment(String enrollmentToken, String code, String ipAddress, String userAgent) {
        UUID continuationId = tokens.getMfaEnrollmentId(enrollmentToken, JwtTokenProvider.MFA_ENROLLMENT_CONFIRM);
        String enrollKey = ENROLL_KEY_PREFIX + continuationId;
        ContinuationState state = readValidState(enrollKey);
        checkCooldown(state.userId());
        if (state.encryptedSecret() == null) {
            throw new InvalidMfaChallengeException();
        }

        User user = lockAndVerifyEligibleUser(state, enrollKey);
        String plaintextSecret = CryptoUtils.decrypt(state.encryptedSecret());
        List<Long> matchedSteps = (code != null && code.matches("[0-9]{6}"))
                ? totp.matchingSteps(plaintextSecret, code, Instant.now().getEpochSecond())
                : List.of();

        List<String> keys = new ArrayList<>();
        keys.add(COOLDOWN_KEY_PREFIX + state.userId());
        keys.add(enrollKey);
        for (Long step : matchedSteps) {
            keys.add(VERIFIED_STEP_PREFIX + state.userId() + ":" + step);
        }
        Long outcome = redis.execute(CONSUME_OR_RECORD_FAILURE,
                keys,
                Integer.toString(matchedSteps.size()),
                "",
                Integer.toString(MAX_ATTEMPTS),
                Integer.toString(COOLDOWN_SECONDS),
                Integer.toString(REPLAY_TTL_SECONDS));
        if (outcome == null || outcome == -1L) {
            throw new InvalidMfaChallengeException();
        }
        if (outcome == -2L) {
            throw new InvalidOtpException("Invalid or expired TOTP code");
        }
        if (outcome > 0L) {
            throw new MfaCooldownException(outcome);
        }

        UserTotpCredential credential = credentials.findByUserId(user.getId())
                .orElseGet(() -> new UserTotpCredential(user.getId(), plaintextSecret));
        credential.setSecret(plaintextSecret);
        credential.setConfirmedAt(Instant.now());
        credentials.saveAndFlush(credential);

        user.setTwoFactorEnabled(true);
        return signInSessions.completeSignIn(user, ipAddress, userAgent, true);
    }

    private ContinuationState readValidState(String enrollKey) {
        String raw = redis.opsForValue().get(enrollKey);
        if (raw == null || raw.isBlank()) {
            throw new InvalidMfaChallengeException();
        }
        try {
            ContinuationState state = objectMapper.readValue(raw, ContinuationState.class);
            if (!PURPOSE.equals(state.purpose()) || state.userId() == null
                    || state.expiresAt() == null || !Instant.now().isBefore(state.expiresAt())) {
                redis.delete(enrollKey);
                throw new InvalidMfaChallengeException();
            }
            return state;
        } catch (JsonProcessingException ex) {
            redis.delete(enrollKey);
            throw new InvalidMfaChallengeException();
        }
    }

    private void checkCooldown(UUID userId) {
        Long ttlSeconds = redis.getExpire(COOLDOWN_KEY_PREFIX + userId);
        if (ttlSeconds != null && ttlSeconds > 0L) {
            throw new MfaCooldownException(ttlSeconds);
        }
    }

    private User lockAndVerifyEligibleUser(ContinuationState state, String enrollKey) {
        User user = users.findByIdForUpdate(state.userId()).orElse(null);
        if (user == null || user.getAuthGeneration() != state.authGeneration()) {
            redis.delete(enrollKey);
            throw new InvalidMfaChallengeException();
        }
        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            redis.delete(enrollKey);
            throw new AccountNotActiveException(user.getStatus(), "Account is not in active status.");
        }
        if (user.isTwoFactorEnabled() || credentials.findByUserIdAndConfirmedAtIsNotNull(user.getId()).isPresent()) {
            redis.delete(enrollKey);
            throw new BaseException("Two-factor authentication is already enrolled.",
                    HttpStatus.CONFLICT, "MFA_ALREADY_ENROLLED") {};
        }
        return user;
    }

    private String writeState(ContinuationState state) {
        try {
            return objectMapper.writeValueAsString(state);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Could not encode enrollment continuation state", ex);
        }
    }

    private record ContinuationState(
            String purpose,
            UUID userId,
            long authGeneration,
            Instant expiresAt,
            String encryptedSecret,
            int failedAttempts
    ) {}
}
