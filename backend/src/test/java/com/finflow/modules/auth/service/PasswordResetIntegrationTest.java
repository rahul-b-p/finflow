package com.finflow.modules.auth.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {"finflow.auth.google.client-id=test-client", "finflow.auth.google.client-secret=test-secret",
        "finflow.auth.google.redirect-uri=https://app.example.test/oauth2/google/callback"})
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named = "FINFLOW_MFA_INTEGRATION", matches = "true")
class PasswordResetIntegrationTest {

    private static final String OLD_PASSWORD = "OldSecureP@ssw0rd1!";
    private static final String NEW_PASSWORD = "NewSecureP@ssw0rd2!";

    @TestConfiguration
    static class MailSinkConfig {
        @Bean
        @Primary
        InMemoryMailSink inMemoryMailSink() {
            return new InMemoryMailSink();
        }
    }

    static class InMemoryMailSink implements PasswordResetEmailPort {
        record SentMail(String recipient, String otp, Duration expiresIn) {}
        final List<SentMail> messages = new CopyOnWriteArrayList<>();

        @Override
        public void sendPasswordResetOtp(String recipientEmail, String otp, Duration expiresIn) {
            messages.add(new SentMail(recipientEmail, otp, expiresIn));
        }

        void clear() {
            messages.clear();
        }
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder passwords;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired SessionService sessions;
    @Autowired InMemoryMailSink mailSink;

    @DynamicPropertySource
    static void isolatedServices(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> Objects.requireNonNull(System.getenv("MFA_TEST_JDBC_URL")));
        registry.add("spring.datasource.username", () -> "mfa_test");
        registry.add("spring.datasource.password", () -> Objects.requireNonNull(System.getenv("MFA_TEST_DB_PASSWORD"), "MFA_TEST_DB_PASSWORD"));
        registry.add("spring.data.redis.host", () -> Objects.requireNonNull(System.getenv("MFA_TEST_REDIS_HOST")));
        registry.add("spring.data.redis.port", () -> 6379);
    }

    @BeforeEach
    void clearSink() {
        mailSink.clear();
    }

    @Test
    void activeUserCompletesResetViaMailSinkAndPurgesAllSessionsAndAuditsUpdate() throws Exception {
        User active = createUser("ACTIVE");
        var firstSession = login(active.getEmail(), OLD_PASSWORD);
        var secondSession = login(active.getEmail(), OLD_PASSWORD);

        mvc.perform(post("/api/v1/auth/password-reset/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + active.getEmail() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("If your email is registered, a password reset code has been sent."));

        assertThat(mailSink.messages).hasSize(1);
        String otp = mailSink.messages.get(0).otp();
        assertThat(otp).matches("^[0-9]{6}$");
        assertThat(redis.getExpire("auth:otp:password_reset:" + active.getId())).isBetween(850L, 900L);

        mvc.perform(post("/api/v1/auth/password-reset/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + active.getEmail() + "\",\"otp\":\"" + otp + "\",\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isOk());

        assertThat(redis.hasKey("auth:user_sessions:" + active.getId())).isFalse();
        assertThat(sessions.getSession(firstSession.get("sessionId").asText())).isEmpty();
        assertThat(sessions.getSession(secondSession.get("sessionId").asText())).isEmpty();

        mvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + firstSession.get("refreshToken").asText() + "\"}"))
                .andExpect(status().isUnauthorized());

        mvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + active.getEmail() + "\",\"password\":\"" + OLD_PASSWORD + "\"}"))
                .andExpect(status().isUnauthorized());

        mvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + active.getEmail() + "\",\"password\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("AUTHENTICATED"));

        var diffJsons = jdbc.queryForList(
                "SELECT diff_data::text FROM users_aud WHERE id = ? AND rev_type = 'UPDATE' ORDER BY audit_id DESC",
                String.class,
                active.getId());
        assertThat(diffJsons).anyMatch(diff -> diff.contains("[PASSWORD_MASKED]"));
        assertThat(diffJsons).allSatisfy(diff -> assertThat(diff).doesNotContain(NEW_PASSWORD, OLD_PASSWORD, active.getEmail()));
    }

    @Test
    void ineligibleAndUnknownAddressesNeverDispatchOtpAndFifthFailureStartsCooldown() throws Exception {
        for (String status : List.of("PENDING_APPROVAL", "SUSPENDED", "REJECTED")) {
            User user = createUser(status);
            mvc.perform(post("/api/v1/auth/password-reset/request")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"email\":\"" + user.getEmail() + "\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.message").value("If your email is registered, a password reset code has been sent."));
            assertThat(redis.hasKey("auth:otp:password_reset:" + user.getId())).isFalse();
        }
        mvc.perform(post("/api/v1/auth/password-reset/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"nobody-" + UUID.randomUUID() + "@example.test\"}"))
                .andExpect(status().isOk());
        assertThat(mailSink.messages).isEmpty();

        User active = createUser("ACTIVE");
        mvc.perform(post("/api/v1/auth/password-reset/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + active.getEmail() + "\"}"))
                .andExpect(status().isOk());
        String validOtp = mailSink.messages.get(0).otp();
        String wrongOtp = validOtp.equals("000000") ? "111111" : "000000";

        for (int i = 0; i < 4; i++) {
            mvc.perform(post("/api/v1/auth/password-reset/confirm")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"email\":\"" + active.getEmail() + "\",\"otp\":\"" + wrongOtp + "\",\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                    .andExpect(status().isBadRequest());
        }
        mvc.perform(post("/api/v1/auth/password-reset/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + active.getEmail() + "\",\"otp\":\"" + wrongOtp + "\",\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER));

        mailSink.clear();
        mvc.perform(post("/api/v1/auth/password-reset/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + active.getEmail() + "\"}"))
                .andExpect(status().isOk());
        assertThat(mailSink.messages).isEmpty();

        mvc.perform(post("/api/v1/auth/password-reset/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + active.getEmail() + "\",\"otp\":\"" + validOtp + "\",\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER));
    }

    private User createUser(String status) {
        User user = new User();
        user.setEmail("reset-" + UUID.randomUUID() + "@example.test");
        user.setPasswordHash(passwords.encode(OLD_PASSWORD));
        user.setFirstName("Reset");
        user.setLastName("User");
        user.setStatus(status);
        return users.saveAndFlush(user);
    }

    private JsonNode login(String email, String password) throws Exception {
        String body = mvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        var node = json.readTree(body);
        String access = node.get("accessToken").asText();
        String payload = new String(java.util.Base64.getUrlDecoder().decode(access.split("\\.")[1]));
        String sid = json.readTree(payload).get("session_id").asText();
        return json.createObjectNode()
                .put("accessToken", access)
                .put("refreshToken", node.get("refreshToken").asText())
                .put("sessionId", sid);
    }
}
