package com.finflow.modules.auth.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.crypto.TotpUtils;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.matchesPattern;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {"finflow.auth.google.client-id=test-client", "finflow.auth.google.client-secret=test-secret",
        "finflow.auth.google.redirect-uri=https://app.example.test/oauth2/google/callback"})
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named = "FINFLOW_MFA_INTEGRATION", matches = "true")
class TotpServiceTest {
    private static final String AUTH = "/api/v1/auth";
    private static final String PASSWORD = "Mfa-Test-Password!";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder passwords;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired TotpUtils totp;
    private User account;
    private String secret;
    private long enrollmentTime;
    private String access;
    private UUID credentialId;

    @DynamicPropertySource
    static void isolatedServices(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> required("MFA_TEST_JDBC_URL"));
        registry.add("spring.datasource.username", () -> "mfa_test");
        registry.add("spring.datasource.password", () -> System.getenv().getOrDefault("MFA_TEST_DB_PASSWORD", "mfa_test"));
        registry.add("spring.data.redis.host", () -> required("MFA_TEST_REDIS_HOST"));
        registry.add("spring.data.redis.port", () -> 6379);
    }

    private static String required(String name) {
        return Objects.requireNonNull(System.getenv(name), name);
    }

    @BeforeEach
    void createAccount() {
        User user = new User();
        user.setEmail(UUID.randomUUID() + "@example.test");
        user.setPasswordHash(passwords.encode(PASSWORD));
        user.setFirstName("Mfa");
        user.setLastName("Test");
        user.setStatus("ACTIVE");
        account = users.saveAndFlush(user);
        jdbc.update("INSERT INTO user_roles (user_id, role_name) VALUES (?, 'END_USER')", account.getId());
    }

    @Test
    void enrollmentChallengeReplayAndAuditedDisable() throws Exception {
        enroll();
        assertThat(jwtPayload(access)).doesNotContain(account.getId().toString());
        mvc.perform(post(AUTH + "/mfa/setup").header("Authorization", "Bearer " + access))
                .andExpect(status().isBadRequest());
        String challenge = challenge();
        assertThat(jwtPayload(challenge)).doesNotContain(account.getId().toString());
        var claims = json.readTree(jwtPayload(challenge));
        assertThat(claims.get("exp").asLong() - claims.get("iat").asLong()).isEqualTo(300);
        mvc.perform(post(AUTH + "/mfa/setup").header("Authorization", "Bearer " + challenge))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/mfa/setup").with(user(new UserPrincipal(account.getId(),
                        account.getEmail(), "missing-test-session", List.of()))))
                .andExpect(status().isUnauthorized());
        verify(access, currentCode()).andExpect(status().isUnauthorized());

        String code = currentCode();
        ResultActions authenticated = verify(challenge, code).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("AUTHENTICATED"))
                .andExpect(jsonPath("$.refreshToken").isNotEmpty());
        assertThat(jwtPayload(body(authenticated).get("accessToken").asText()))
                .doesNotContain(account.getId().toString());
        verify(challenge, nextCode()).andExpect(status().isUnauthorized());
        verify(challenge(), code).andExpect(status().isBadRequest());

        call("/mfa/disable", access, json.createObjectNode().put("password", "wrong").put("code", currentCode()))
                .andExpect(status().isBadRequest());
        call("/mfa/disable", access, json.createObjectNode().put("password", PASSWORD).put("code", nextCode()))
                .andExpect(status().isOk());
        assertThat(users.findById(account.getId()).orElseThrow().isTwoFactorEnabled()).isFalse();
        var audits = jdbc.queryForList("SELECT rev_type, diff_data, modified_by FROM user_totp_credentials_aud "
                + "WHERE id = ? ORDER BY audit_id", credentialId);
        assertThat(audits).extracting(row -> row.get("rev_type")).containsExactly("INSERT", "UPDATE", "DELETE");
        assertThat(audits.toString()).doesNotContain(secret, account.getEmail(), PASSWORD, account.getId().toString())
                .contains("confirmedAt");
        assertThat(jdbc.queryForList("SELECT diff_data FROM users_aud WHERE id = ?", String.class, account.getId()))
                .anyMatch(diff -> diff.contains("\"twoFactorEnabled\"") && diff.contains("\"new\":true"));
    }

    @Test
    void setupUsesTheLiveRoleEvenWithTheSameBearer() throws Exception {
        String bearer = body(login().andExpect(status().isOk())).get("accessToken").asText();
        jdbc.update("DELETE FROM user_roles WHERE user_id = ?", account.getId());
        mvc.perform(post(AUTH + "/mfa/setup").header("Authorization", "Bearer " + bearer))
                .andExpect(status().isForbidden());
        jdbc.update("INSERT INTO user_roles (user_id, role_name) VALUES (?, 'END_USER')", account.getId());
        mvc.perform(post(AUTH + "/mfa/setup").header("Authorization", "Bearer " + bearer))
                .andExpect(status().isOk());
    }

    @Test
    void fifthFailureAcrossReissuanceLocksAccountAndDoesNotReviveOldChallenge() throws Exception {
        enroll();
        String token = challenge();
        String incorrect = invalidCode();
        for (int i = 0; i < 4; i++) {
            verify(token, incorrect).andExpect(status().isBadRequest());
            token = challenge();
        }
        verify(token, incorrect).andExpect(status().isTooManyRequests())
                .andExpect(result -> assertThat(Long.parseLong(result.getResponse().getHeader("Retry-After")))
                        .isBetween(1L, 300L))
                .andExpect(content().contentTypeCompatibleWith("application/problem+json"));
        verify(token, currentCode()).andExpect(status().isTooManyRequests());
        mvc.perform(post(AUTH + "/login").header("Origin", "http://localhost:5173")
                        .contentType("application/json").content(loginRequest().toString()))
                .andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"))
                .andExpect(header().string("Access-Control-Expose-Headers", org.hamcrest.Matchers.containsString("Retry-After")));

        // Expire only this fixture's cooldown instead of waiting five minutes.
        assertThat(redis.delete("auth:mfa:cooldown:" + account.getId())).isTrue();
        verify(token, currentCode()).andExpect(status().isUnauthorized());
        verify(challenge(), currentCode()).andExpect(status().isOk());
    }

    @Test
    void expiredChallengeAndSuspendedAccountCannotCreateSession() throws Exception {
        enroll();
        String token = challenge();
        String jti = json.readTree(jwtPayload(token)).get("jti").asText();
        String key = "auth:mfa:challenge:" + jti;
        assertThat(redis.getExpire(key)).isBetween(1L, 300L);
        assertThat(redis.expire(key, Duration.ZERO)).isTrue();
        verify(token, currentCode()).andExpect(status().isUnauthorized());

        token = challenge();
        User suspended = users.findById(account.getId()).orElseThrow();
        suspended.setStatus("SUSPENDED");
        users.saveAndFlush(suspended);
        verify(token, currentCode()).andExpect(status().isUnauthorized());
        assertThat(redis.opsForSet().size("auth:user_sessions:" + account.getId())).isEqualTo(1);
    }

    @Test
    void concurrentVerificationIssuesOnlyOneSession() throws Exception {
        enroll();
        String token = challenge();
        String code = currentCode();
        var ready = new CountDownLatch(2);
        var start = new CountDownLatch(1);
        java.util.concurrent.Callable<Integer> submit = () -> {
            ready.countDown();
            if (!start.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Verification did not start");
            return verify(token, code).andReturn().getResponse().getStatus();
        };
        var pool = Executors.newFixedThreadPool(2);
        try {
            var first = pool.submit(submit);
            var second = pool.submit(submit);
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            start.countDown();
            assertThat(List.of(first.get(10, TimeUnit.SECONDS), second.get(10, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(200, 401);
        } finally {
            pool.shutdownNow();
        }
        assertThat(redis.opsForSet().size("auth:user_sessions:" + account.getId())).isEqualTo(2);
    }

    private void enroll() throws Exception {
        access = body(login().andExpect(status().isOk())).get("accessToken").asText();
        var setup = body(mvc.perform(post(AUTH + "/mfa/setup").header("Authorization", "Bearer " + access))
                .andExpect(status().isOk()).andExpect(jsonPath("$.qrCodeUri", matchesPattern("otpauth://totp/FinFlow:.*"))));
        secret = setup.get("secret").asText();
        assertThat(secret).matches("[A-Z2-7]{32}");
        credentialId = jdbc.queryForObject("SELECT id FROM user_totp_credentials WHERE user_id = ?", UUID.class, account.getId());
        assertThat(jdbc.queryForObject("SELECT secret FROM user_totp_credentials WHERE user_id = ?", String.class,
                account.getId())).isNotEqualTo(secret);
        assertThat(users.findById(account.getId()).orElseThrow().isTwoFactorEnabled()).isFalse();
        enrollmentTime = Instant.now().getEpochSecond();
        call("/mfa/confirm", access, json.createObjectNode().put("code", currentCode())).andExpect(status().isOk());
        assertThat(users.findById(account.getId()).orElseThrow().isTwoFactorEnabled()).isTrue();
    }

    private String currentCode() { return totp.generateCode(secret, enrollmentTime); }
    private String nextCode() {
        long now = Instant.now().getEpochSecond();
        return totp.generateCode(secret, now + (now / 30 == enrollmentTime / 30 ? 30 : 0));
    }
    private String invalidCode() {
        long now = Instant.now().getEpochSecond();
        var nearby = java.util.stream.LongStream.rangeClosed(-2, 2).mapToObj(i -> totp.generateCode(secret, now + 30 * i)).toList();
        return java.util.stream.Stream.of("000000", "111111", "222222", "333333", "444444", "555555")
                .filter(code -> !nearby.contains(code)).findFirst().orElseThrow();
    }
    private JsonNode loginRequest() {
        return json.createObjectNode().put("email", account.getEmail()).put("password", PASSWORD);
    }
    private ResultActions login() throws Exception {
        return call("/login", null, loginRequest());
    }
    private String challenge() throws Exception {
        return body(login().andExpect(status().isOk()).andExpect(jsonPath("$.status").value("MFA_REQUIRED"))
                .andExpect(jsonPath("$.expiresIn").value(300)).andExpect(jsonPath("$.accessToken").doesNotExist()))
                .get("mfaToken").asText();
    }
    private ResultActions verify(String token, String code) throws Exception {
        return call("/mfa/verify", null, json.createObjectNode().put("mfaToken", token).put("code", code));
    }
    private ResultActions call(String path, String bearer, JsonNode request) throws Exception {
        var builder = post(AUTH + path).contentType("application/json").content(request.toString());
        if (bearer != null) builder.header("Authorization", "Bearer " + bearer);
        return mvc.perform(builder);
    }
    private JsonNode body(ResultActions result) throws Exception {
        return json.readTree(result.andReturn().getResponse().getContentAsByteArray());
    }
    private String jwtPayload(String token) {
        return new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]), StandardCharsets.UTF_8);
    }
}
