package com.finflow.modules.auth.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.exception.InvalidOtpException;
import com.finflow.core.exception.PasswordResetCooldownException;
import com.finflow.modules.auth.dto.request.PasswordResetConfirmRequest;
import com.finflow.modules.auth.dto.response.MessageResponse;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import jakarta.persistence.EntityManager;
import org.apache.commons.codec.digest.DigestUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {

    private static final String EMAIL = "member@finflow.internal";
    private static final String UNIFORM_ACK = "If your email is registered, a password reset code has been sent.";

    private final ObjectMapper objectMapper = Jackson2ObjectMapperBuilder.json().build();

    @Mock private UserRepository userRepository;
    @Mock private StringRedisTemplate redisTemplate;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private SessionService sessionService;
    @Mock private PasswordResetEmailPort emailPort;
    @Mock private EntityManager entityManager;

    private PasswordResetService service;

    @BeforeEach
    void setUp() {
        service = new PasswordResetService(userRepository, redisTemplate, objectMapper, passwordEncoder,
                sessionService, emailPort, entityManager);
    }

    @Test
    void requestResetIssuesHashedSixDigitOtpAndDispatchesEmailForActiveUser() throws Exception {
        User active = user("ACTIVE");
        when(userRepository.findUserByEmail(EMAIL)).thenReturn(Optional.of(active));
        when(redisTemplate.execute(any(RedisScript.class), eq(List.of(
                "auth:otp:password_reset:cooldown:" + active.getId(),
                "auth:otp:password_reset:" + active.getId())), any(), eq("900")))
                .thenReturn(0L);

        MessageResponse response = service.requestReset("  Member@FinFlow.Internal ");

        assertThat(response.getMessage()).isEqualTo(UNIFORM_ACK);

        ArgumentCaptor<String> otpCaptor = ArgumentCaptor.forClass(String.class);
        verify(emailPort).sendPasswordResetOtp(eq(EMAIL), otpCaptor.capture(), eq(Duration.ofMinutes(15)));
        String sentOtp = otpCaptor.getValue();
        assertThat(sentOtp).matches("^[0-9]{6}$");

        ArgumentCaptor<String> payloadCaptor = ArgumentCaptor.forClass(String.class);
        verify(redisTemplate).execute(any(RedisScript.class), eq(List.of(
                "auth:otp:password_reset:cooldown:" + active.getId(),
                "auth:otp:password_reset:" + active.getId())), payloadCaptor.capture(), eq("900"));
        var stored = objectMapper.readTree(payloadCaptor.getValue());
        assertThat(stored.get("hashedOtp").asText()).isEqualTo(DigestUtils.sha256Hex(sentOtp));
        assertThat(stored.get("attempts").asInt()).isZero();
        assertThat(payloadCaptor.getValue()).doesNotContain(sentOtp);
    }

    @Test
    void requestResetReturnsUniformAcknowledgmentForUnknownEmailWithoutSending() {
        when(userRepository.findUserByEmail("unknown@finflow.internal")).thenReturn(Optional.empty());

        MessageResponse response = service.requestReset("unknown@finflow.internal");

        assertThat(response.getMessage()).isEqualTo(UNIFORM_ACK);
        verifyNoInteractions(redisTemplate, emailPort);
    }

    @ParameterizedTest
    @ValueSource(strings = {"PENDING_APPROVAL", "SUSPENDED", "REJECTED"})
    void requestResetSuppressesOtpAndEmailForIneligibleStatuses(String status) {
        User ineligible = user(status);
        when(userRepository.findUserByEmail(EMAIL)).thenReturn(Optional.of(ineligible));

        MessageResponse response = service.requestReset(EMAIL);

        assertThat(response.getMessage()).isEqualTo(UNIFORM_ACK);
        verifyNoInteractions(redisTemplate, emailPort);
    }

    @Test
    void requestResetSuppressesDeliveryDuringCooldownWhileKeepingUniformResponse() {
        User active = user("ACTIVE");
        when(userRepository.findUserByEmail(EMAIL)).thenReturn(Optional.of(active));
        when(redisTemplate.execute(any(RedisScript.class), eq(List.of(
                "auth:otp:password_reset:cooldown:" + active.getId(),
                "auth:otp:password_reset:" + active.getId())), any(), eq("900")))
                .thenReturn(240L);

        MessageResponse response = service.requestReset(EMAIL);

        assertThat(response.getMessage()).isEqualTo(UNIFORM_ACK);
        verifyNoInteractions(emailPort);
    }

    @Test
    void confirmResetUpdatesPasswordAndRevokesAllActiveSessions() {
        User active = user("ACTIVE");
        active.setMustChangePassword(true);
        active.setFailedLoginAttempts(4);
        when(userRepository.findUserByEmail(EMAIL)).thenReturn(Optional.of(active));
        when(userRepository.findByIdForUpdate(active.getId())).thenReturn(Optional.of(active));
        when(redisTemplate.execute(any(RedisScript.class), eq(List.of(
                "auth:otp:password_reset:cooldown:" + active.getId(),
                "auth:otp:password_reset:" + active.getId())),
                eq(DigestUtils.sha256Hex("492019")), eq("5"), eq("300")))
                .thenReturn(0L);
        when(passwordEncoder.encode("BrandNewP@ss2026!")).thenReturn("$2a$12$encodedHash");

        MessageResponse response = service.confirmReset(
                new PasswordResetConfirmRequest(EMAIL, "492019", "BrandNewP@ss2026!"));

        assertThat(response.getMessage()).contains("Password reset successful");
        assertThat(active.getPasswordHash()).isEqualTo("$2a$12$encodedHash");
        assertThat(active.isMustChangePassword()).isFalse();
        assertThat(active.getFailedLoginAttempts()).isZero();
        verify(userRepository).saveAndFlush(active);
        verify(sessionService).revokeAllUserSessions(active.getId());
    }

    @Test
    void confirmResetThrowsInvalidOtpOnMismatchOrExpiredCode() {
        User active = user("ACTIVE");
        when(userRepository.findUserByEmail(EMAIL)).thenReturn(Optional.of(active));
        when(userRepository.findByIdForUpdate(active.getId())).thenReturn(Optional.of(active));
        when(redisTemplate.execute(any(RedisScript.class), eq(List.of(
                "auth:otp:password_reset:cooldown:" + active.getId(),
                "auth:otp:password_reset:" + active.getId())),
                eq(DigestUtils.sha256Hex("000000")), eq("5"), eq("300")))
                .thenReturn(-2L);

        assertThatThrownBy(() -> service.confirmReset(
                new PasswordResetConfirmRequest(EMAIL, "000000", "BrandNewP@ss2026!")))
                .isInstanceOf(InvalidOtpException.class);
        verify(userRepository, never()).saveAndFlush(any());
        verifyNoInteractions(sessionService);
    }

    @Test
    void confirmResetThrowsCooldownOnFifthFailureOrActiveCooldown() {
        User active = user("ACTIVE");
        when(userRepository.findUserByEmail(EMAIL)).thenReturn(Optional.of(active));
        when(userRepository.findByIdForUpdate(active.getId())).thenReturn(Optional.of(active));
        when(redisTemplate.execute(any(RedisScript.class), eq(List.of(
                "auth:otp:password_reset:cooldown:" + active.getId(),
                "auth:otp:password_reset:" + active.getId())),
                eq(DigestUtils.sha256Hex("000000")), eq("5"), eq("300")))
                .thenReturn(300L);

        assertThatThrownBy(() -> service.confirmReset(
                new PasswordResetConfirmRequest(EMAIL, "000000", "BrandNewP@ss2026!")))
                .isInstanceOf(PasswordResetCooldownException.class)
                .satisfies(ex -> assertThat(((PasswordResetCooldownException) ex).getRetryAfterSeconds()).isEqualTo(300L));
        verify(userRepository, never()).saveAndFlush(any());
        verifyNoInteractions(sessionService);
    }

    @ParameterizedTest
    @ValueSource(strings = {"PENDING_APPROVAL", "SUSPENDED", "REJECTED"})
    void confirmResetRejectsIneligibleAccountsWithoutMutatingState(String status) {
        User ineligible = user(status);
        ineligible.setPasswordHash("unchanged-hash");
        when(userRepository.findUserByEmail(EMAIL)).thenReturn(Optional.of(ineligible));
        when(userRepository.findByIdForUpdate(ineligible.getId())).thenReturn(Optional.of(ineligible));

        assertThatThrownBy(() -> service.confirmReset(
                new PasswordResetConfirmRequest(EMAIL, "492019", "BrandNewP@ss2026!")))
                .isInstanceOf(InvalidOtpException.class);
        assertThat(ineligible.getPasswordHash()).isEqualTo("unchanged-hash");
        verifyNoInteractions(redisTemplate, sessionService);
    }

    private static User user(String status) {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail(EMAIL);
        user.setStatus(status);
        return user;
    }
}
