package com.finflow.modules.auth.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.exception.InvalidOtpException;
import com.finflow.core.exception.PasswordResetCooldownException;
import com.finflow.modules.auth.dto.request.PasswordResetConfirmRequest;
import com.finflow.modules.auth.dto.response.MessageResponse;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import jakarta.persistence.EntityManager;
import org.apache.commons.codec.digest.DigestUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

/**
 * Orchestrates self-service password recovery via time-limited 6-digit email OTPs
 * with brute-force cooldowns and full cross-device session revocation.
 */
@Service
public class PasswordResetService {

    private static final Logger log = LoggerFactory.getLogger(PasswordResetService.class);
    private static final String OTP_PREFIX = "auth:otp:password_reset:";
    private static final String COOLDOWN_PREFIX = "auth:otp:password_reset:cooldown:";
    private static final Duration OTP_TTL = Duration.ofMinutes(15);
    private static final int COOLDOWN_SECONDS = 300;
    private static final int MAX_ATTEMPTS = 5;
    private static final String UNIFORM_REQUEST_ACK =
            "If your email is registered, a password reset code has been sent.";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final DefaultRedisScript<Long> ISSUE_OTP = new DefaultRedisScript<>("""
            local cooldown = redis.call('PTTL', KEYS[1])
            if cooldown >= 0 then return math.max(1, math.ceil(cooldown / 1000)) end
            redis.call('SET', KEYS[2], ARGV[1], 'EX', ARGV[2])
            return 0
            """, Long.class);

    private static final DefaultRedisScript<Long> VERIFY_OTP = new DefaultRedisScript<>("""
            local cooldown = redis.call('PTTL', KEYS[1])
            if cooldown >= 0 then return math.max(1, math.ceil(cooldown / 1000)) end
            local raw = redis.call('GET', KEYS[2])
            if not raw then return -1 end
            local record = cjson.decode(raw)
            if record.hashedOtp == ARGV[1] then
                redis.call('DEL', KEYS[2])
                return 0
            end
            local attempts = (record.attempts or 0) + 1
            if attempts >= tonumber(ARGV[2]) then
                redis.call('SET', KEYS[1], '1', 'EX', ARGV[3])
                redis.call('DEL', KEYS[2])
                return tonumber(ARGV[3])
            end
            record.attempts = attempts
            redis.call('SET', KEYS[2], cjson.encode(record), 'KEEPTTL')
            return -2
            """, Long.class);

    private record OtpRecord(String hashedOtp, int attempts, Instant expiresAt) {}

    private final UserRepository userRepository;
    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;
    private final PasswordEncoder passwordEncoder;
    private final SessionService sessionService;
    private final PasswordResetEmailPort emailPort;
    private final EntityManager entityManager;

    public PasswordResetService(UserRepository userRepository,
                                StringRedisTemplate redisTemplate,
                                ObjectMapper objectMapper,
                                PasswordEncoder passwordEncoder,
                                SessionService sessionService,
                                PasswordResetEmailPort emailPort,
                                EntityManager entityManager) {
        this.userRepository = userRepository;
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
        this.passwordEncoder = passwordEncoder;
        this.sessionService = sessionService;
        this.emailPort = emailPort;
        this.entityManager = entityManager;
    }

    /**
     * Initiates password recovery. Only ACTIVE accounts are eligible for OTP generation and email delivery;
     * unknown or non-ACTIVE accounts and accounts in cooldown receive the same uniform acknowledgment.
     */
    public MessageResponse requestReset(String rawEmail) {
        String normalizedEmail = normalizeEmail(rawEmail);
        Optional<User> candidate = userRepository.findUserByEmail(normalizedEmail);
        if (candidate.isEmpty() || !"ACTIVE".equalsIgnoreCase(candidate.get().getStatus())) {
            log.debug("Password reset request acknowledged without dispatch for ineligible or unknown address");
            return new MessageResponse(UNIFORM_REQUEST_ACK);
        }

        User user = candidate.get();
        String otp = generateNumericOtp();
        String payload = serialize(new OtpRecord(DigestUtils.sha256Hex(otp), 0, Instant.now().plus(OTP_TTL)));

        Long result = redisTemplate.execute(
                ISSUE_OTP,
                List.of(cooldownKey(user.getId()), otpKey(user.getId())),
                payload,
                Long.toString(OTP_TTL.toSeconds())
        );

        if (Long.valueOf(0L).equals(result)) {
            emailPort.sendPasswordResetOtp(user.getEmail(), otp, OTP_TTL);
        } else {
            log.debug("Password reset request suppressed due to active cooldown");
        }
        return new MessageResponse(UNIFORM_REQUEST_ACK);
    }

    /**
     * Verifies the 6-digit OTP, updates the BCrypt password hash inside an ACID transaction
     * (recording the mutation in users_aud), and revokes all active sessions across devices.
     */
    @Transactional
    public MessageResponse confirmReset(PasswordResetConfirmRequest request) {
        String normalizedEmail = normalizeEmail(request.getEmail());
        User candidate = userRepository.findUserByEmail(normalizedEmail)
                .orElseThrow(() -> new InvalidOtpException("Invalid or expired password reset code"));

        User user = userRepository.findByIdForUpdate(candidate.getId())
                .orElseThrow(() -> new InvalidOtpException("Invalid or expired password reset code"));
        entityManager.refresh(user);

        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            throw new InvalidOtpException("Invalid or expired password reset code");
        }

        Long result = redisTemplate.execute(
                VERIFY_OTP,
                List.of(cooldownKey(user.getId()), otpKey(user.getId())),
                DigestUtils.sha256Hex(request.getOtp().trim()),
                Integer.toString(MAX_ATTEMPTS),
                Integer.toString(COOLDOWN_SECONDS)
        );

        checkVerifyResult(result);

        user.setPasswordHash(passwordEncoder.encode(request.getNewPassword()));
        user.setMustChangePassword(false);
        user.setFailedLoginAttempts(0);
        userRepository.saveAndFlush(user);

        sessionService.revokeAllUserSessions(user.getId());
        log.info("Password reset completed and all sessions revoked for userId={}", user.getId());
        return new MessageResponse("Password reset successful. All active sessions have been terminated.");
    }

    private static void checkVerifyResult(Long result) {
        if (result == null) {
            throw new IllegalStateException("No password reset state returned from Redis");
        }
        if (result > 0) {
            throw new PasswordResetCooldownException(result);
        }
        if (result != 0) {
            throw new InvalidOtpException("Invalid or expired password reset code");
        }
    }

    private String serialize(OtpRecord record) {
        try {
            return objectMapper.writeValueAsString(record);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize password reset OTP state", e);
        }
    }

    private static String normalizeEmail(String email) {
        return email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
    }

    private static String generateNumericOtp() {
        return String.format("%06d", SECURE_RANDOM.nextInt(1_000_000));
    }

    private static String otpKey(UUID userId) {
        return OTP_PREFIX + userId;
    }

    private static String cooldownKey(UUID userId) {
        return COOLDOWN_PREFIX + userId;
    }
}
