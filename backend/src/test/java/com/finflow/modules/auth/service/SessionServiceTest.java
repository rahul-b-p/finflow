package com.finflow.modules.auth.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.config.JwtProperties;
import com.finflow.core.exception.InvalidCredentialsException;
import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.dto.response.TokenResponse;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import org.apache.commons.codec.digest.DigestUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SessionServiceTest {

    private static final Duration REFRESH_TTL = Duration.ofHours(12);

    private final ObjectMapper objectMapper = Jackson2ObjectMapperBuilder.json().build();

    @Mock
    private StringRedisTemplate redisTemplate;

    @Mock
    private ValueOperations<String, String> values;

    @Mock
    private UserRepository users;

    private SessionService sessionService;

    @BeforeEach
    void setUp() {
        JwtProperties jwtProperties = new JwtProperties();
        jwtProperties.setRefreshExpirationMs(REFRESH_TTL.toMillis());
        sessionService = new SessionService(redisTemplate, objectMapper, new IdObfuscationService(), jwtProperties,
                new JwtTokenProvider(jwtProperties), users);
    }

    @Test
    void createSessionStoresAesKeyHashedRefreshIndexAndUserMembership() throws Exception {
        UUID userId = UUID.randomUUID();
        List<String> roles = List.of("END_USER");
        Instant beforeCreation = Instant.now();

        var result = sessionService.createSession(userId, "ACTIVE", roles, "192.0.2.10", "FinFlow test");

        Instant afterCreation = Instant.now();
        assertThat(Base64.getDecoder().decode(result.sessionEncryptionKey())).hasSize(32);
        assertThat(result.refreshToken()).startsWith("ff_ref_");

        ArgumentCaptor<String> sessionJson = ArgumentCaptor.forClass(String.class);
        String refreshKey = "auth:refresh:" + DigestUtils.sha256Hex(result.refreshToken());
        ArgumentCaptor<String> refreshJson = ArgumentCaptor.forClass(String.class);
        verify(redisTemplate).execute(any(RedisScript.class), eq(List.of("auth:session:" + result.sessionId(),
                        refreshKey, "auth:user_sessions:" + userId)), sessionJson.capture(), refreshJson.capture(),
                eq(result.sessionId()), eq(Long.toString(REFRESH_TTL.toMillis())));
        SessionData session = objectMapper.readValue(sessionJson.getValue(), SessionData.class);
        assertThat(session.getSessionId()).isEqualTo(result.sessionId());
        assertThat(session.getUserId()).isEqualTo(userId);
        assertThat(session.getSessionEncryptionKey()).isEqualTo(result.sessionEncryptionKey());
        assertThat(session.getUserStatus()).isEqualTo("ACTIVE");
        assertThat(session.getRoles()).containsExactlyElementsOf(roles);
        assertThat(session.getIpAddress()).isEqualTo("192.0.2.10");
        assertThat(session.getUserAgent()).isEqualTo("FinFlow test");
        assertThat(session.getDecryptionFailures()).isZero();
        assertThat(session.getAuthGeneration()).isEqualTo(1L);


        assertThat(refreshJson.getValue()).doesNotContain(result.refreshToken());
        assertThat(sessionJson.getValue()).doesNotContain(result.refreshToken());

        RefreshTokenData refresh = objectMapper.readValue(refreshJson.getValue(), RefreshTokenData.class);
        assertThat(refresh.getSessionId()).isEqualTo(result.sessionId());
        assertThat(refresh.getUserId()).isEqualTo(userId);
        assertThat(refresh.getExpiresAt()).isBetween(beforeCreation.plus(REFRESH_TTL), afterCreation.plus(REFRESH_TTL));

    }

    @Test
    void createSessionIssuesDistinctCredentialsForEachSessionOfTheSameUser() {
        UUID userId = UUID.randomUUID();

        var first = sessionService.createSession(userId, "ACTIVE", List.of("END_USER"), null, null);
        var second = sessionService.createSession(userId, "ACTIVE", List.of("END_USER"), null, null);

        assertThat(second.sessionId()).isNotEqualTo(first.sessionId());
        assertThat(second.sessionEncryptionKey()).isNotEqualTo(first.sessionEncryptionKey());
        assertThat(second.refreshToken()).isNotEqualTo(first.refreshToken());
    }

    @Test
    void rejectsMissingAndMalformedTokensBeforeReadingRedis() {
        for (String token : new String[] {null, "", " ", "ff_ref_invalid"}) {
            assertThatThrownBy(() -> sessionService.rotateRefreshToken(token, null, null))
                    .isInstanceOf(InvalidCredentialsException.class);
        }
        verifyNoInteractions(redisTemplate);
    }

    @Test
    void usesOnlyTheValidatedGraceResultWhenTheRefreshIndexIsGone() throws Exception {
        String token = "ff_ref_" + "a".repeat(48);
        String hash = DigestUtils.sha256Hex(token);
        UUID userId = UUID.randomUUID();
        User active = new User();
        active.setId(userId);
        active.setStatus("ACTIVE");
        active.setAuthGeneration(1L);
        when(users.findById(userId)).thenReturn(java.util.Optional.of(active));
        when(redisTemplate.opsForValue()).thenReturn(values);
        SessionData liveSession = new SessionData("sid", userId, "key", "ACTIVE", List.of("END_USER"), null, null);
        when(redisTemplate.execute(any(RedisScript.class), eq(List.of("auth:session:sid")),
                eq("auth:user_sessions:"), eq("sid")))
                .thenReturn(objectMapper.writeValueAsString(liveSession));
        when(redisTemplate.execute(any(RedisScript.class), eq(List.of("auth:refresh:grace:" + hash)),
                eq("auth:session:"), eq("auth:refresh:"), eq("auth:user_sessions:")))
                .thenReturn("""
                        {"sessionId":"sid","replacementHash":"hash","userId":"%s","authGeneration":1,
                        "response":{"accessToken":"jwt","refreshToken":"replacement","tokenType":"Bearer","expiresIn":900}}
                        """.formatted(userId), (String) null);

        assertThat(sessionService.rotateRefreshToken(token, null, null))
                .isEqualTo(new TokenResponse("jwt", "replacement", "Bearer", 900));
        assertThatThrownBy(() -> sessionService.rotateRefreshToken(token, null, null))
                .isInstanceOf(InvalidCredentialsException.class);
    }

    @Test
    void terminatesSessionOnThirdConsecutiveDecryptionFailure() throws Exception {
        String sessionId = UUID.randomUUID().toString();
        UUID userId = UUID.randomUUID();
        SessionData session = new SessionData(sessionId, userId, "aes-key", "ACTIVE", List.of("END_USER"), null, null);
        session.setDecryptionFailures(2);
        String serialized = objectMapper.writeValueAsString(session);

        when(redisTemplate.opsForValue()).thenReturn(values);
        when(values.get("auth:session:" + sessionId)).thenReturn(serialized);
        when(redisTemplate.execute(any(RedisScript.class), eq(List.of("auth:session:" + sessionId, "auth:user_sessions:" + userId)),
                eq(serialized), eq(sessionId))).thenReturn(1L);

        assertThatThrownBy(() -> sessionService.incrementDecryptionFailures(sessionId))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessageContaining("excessive decryption failures");
    }
}
