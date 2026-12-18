package com.finflow.modules.auth.service;

import com.finflow.core.exception.InvalidMfaChallengeException;
import com.finflow.core.exception.InvalidOtpException;
import com.finflow.core.exception.MfaCooldownException;
import com.finflow.core.security.JwtTokenProvider;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Component
class MfaChallengeStore {
    private static final int MAX_FAILURES = 5;
    private static final int REPLAY_TTL_SECONDS = 90;
    private static final int COOLDOWN_SECONDS = 300;
    private static final String ACTIVE = "auth:mfa:active:";
    private static final String CHALLENGE = "auth:mfa:challenge:";
    private static final String FAILURES = "auth:mfa:failures:";
    private static final String COOLDOWN = "auth:mfa:cooldown:";
    private static final String VERIFIED = "auth:totp:verified:";

    private static final DefaultRedisScript<Long> ISSUE = new DefaultRedisScript<>("""
            local cooldown = redis.call('PTTL', KEYS[1])
            if cooldown >= 0 then return math.max(1, math.ceil(cooldown / 1000)) end
            redis.call('SET', KEYS[2], ARGV[1], 'EX', ARGV[3])
            redis.call('SET', KEYS[3], ARGV[2], 'EX', ARGV[3])
            return 0
            """, Long.class);

    // Validate, mark the matching time steps, and consume the challenge in one Redis operation.
    // Keep failures at account scope until success or the fifth failure; issuance never resets them.
    private static final DefaultRedisScript<Long> VERIFY = new DefaultRedisScript<>("""
            local cooldown = redis.call('PTTL', KEYS[1])
            if cooldown >= 0 then return math.max(1, math.ceil(cooldown / 1000)) end
            if redis.call('GET', KEYS[2]) ~= ARGV[1] then return -1 end
            if #KEYS == 3 then
                if redis.call('INCR', KEYS[3]) >= tonumber(ARGV[2]) then
                    redis.call('SET', KEYS[1], '1', 'EX', ARGV[3])
                    redis.call('DEL', KEYS[2], KEYS[3])
                    return tonumber(ARGV[3])
                end
                return -2
            end
            for i = 4, #KEYS do
                if redis.call('EXISTS', KEYS[i]) == 1 then return -2 end
            end
            for i = 4, #KEYS do
                redis.call('SET', KEYS[i], '1', 'EX', ARGV[4])
            end
            redis.call('DEL', KEYS[2], KEYS[3])
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;

    record ChallengeAccount(UUID userId, long authGeneration) {}

    MfaChallengeStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    void issue(UUID userId, UUID challengeId, long authGeneration) {
        Long result = redis.execute(ISSUE, List.of(COOLDOWN + userId, ACTIVE + userId, CHALLENGE + challengeId),
                challengeId.toString(), userId + ":" + authGeneration, Integer.toString(JwtTokenProvider.MFA_CHALLENGE_SECONDS));
        checkResult(result);
    }

    ChallengeAccount resolveAccount(UUID challengeId) {
        String raw = redis.opsForValue().get(CHALLENGE + challengeId);
        if (raw == null || raw.isBlank()) {
            throw new InvalidMfaChallengeException();
        }
        int sep = raw.indexOf(':');
        try {
            if (sep < 0) {
                return new ChallengeAccount(UUID.fromString(raw), 1L);
            }
            UUID userId = UUID.fromString(raw.substring(0, sep));
            long generation = Long.parseLong(raw.substring(sep + 1));
            if (generation < 1) {
                throw new InvalidMfaChallengeException();
            }
            return new ChallengeAccount(userId, generation);
        } catch (IllegalArgumentException ex) {
            throw new InvalidMfaChallengeException();
        }
    }

    void verify(UUID userId, UUID challengeId, List<Long> matchingSteps) {
        List<String> keys = new ArrayList<>(List.of(COOLDOWN + userId, ACTIVE + userId, FAILURES + userId));
        matchingSteps.forEach(step -> keys.add(VERIFIED + userId + ":" + step));
        Long result = redis.execute(VERIFY, keys, challengeId.toString(), Integer.toString(MAX_FAILURES),
                Integer.toString(COOLDOWN_SECONDS), Integer.toString(REPLAY_TTL_SECONDS));
        checkResult(result);
    }

    void invalidate(UUID userId) {
        redis.delete(ACTIVE + userId);
    }

    private static void checkResult(Long result) {
        if (result == null) {
            throw new IllegalStateException("No MFA state returned from Redis");
        }
        if (result > 0) {
            throw new MfaCooldownException(result);
        }
        if (result == -1) {
            throw new InvalidMfaChallengeException();
        }
        if (result == -2) {
            throw new InvalidOtpException("Invalid, expired, or already used MFA code");
        }
        if (result != 0) {
            throw new IllegalStateException("Unexpected MFA state returned from Redis");
        }
    }
}
