package com.finflow.modules.auth.service;

import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.mockito.ArgumentCaptor;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {"finflow.auth.google.client-id=test-client", "finflow.auth.google.client-secret=test-secret",
        "finflow.auth.google.redirect-uri=https://app.example.test/oauth2/google/callback"})
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named = "FINFLOW_MFA_INTEGRATION", matches = "true")
class GoogleOAuth2IntegrationTest {
    private static final String START = "/api/v1/auth/oauth2/google";
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired UserRepository users;
    @MockBean GoogleOidcClient google;

    @DynamicPropertySource
    static void isolatedServices(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> Objects.requireNonNull(System.getenv("MFA_TEST_JDBC_URL")));
        registry.add("spring.datasource.username", () -> "mfa_test");
        registry.add("spring.datasource.password", () -> Objects.requireNonNull(System.getenv("MFA_TEST_DB_PASSWORD"), "MFA_TEST_DB_PASSWORD"));
        registry.add("spring.data.redis.host", () -> Objects.requireNonNull(System.getenv("MFA_TEST_REDIS_HOST")));
        registry.add("spring.data.redis.port", () -> 6379);
    }

    @Test
    void wrongBrowserCannotConsumeAndConcurrentMatchingCallbacksProvisionOnce() throws Exception {
        String email = UUID.randomUUID() + "@gmail.com";
        String sub = UUID.randomUUID().toString();
        when(google.exchange(eq("test-code"), anyString(), anyString()))
                .thenReturn(new GoogleOidcClient.Profile(sub, email, "Google", "Member", true));
        Attempt attempt = start();
        mvc.perform(post(START + "/callback").contentType("application/json").content(attempt.body()))
                .andExpect(status().isBadRequest());
        mvc.perform(post(START + "/callback").cookie(new Cookie(attempt.cookie().getName(), "x".repeat(43)))
                .contentType("application/json").content(attempt.body())).andExpect(status().isBadRequest());
        var executor = Executors.newFixedThreadPool(2);
        var go = new CountDownLatch(1);
        try {
            var first = executor.submit(() -> { go.await(); return callback(attempt); });
            var second = executor.submit(() -> { go.await(); return callback(attempt); });
            go.countDown();
            var responses = java.util.List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));
            assertThat(responses.stream().map(r -> r.getStatus()).toList()).containsExactlyInAnyOrder(201, 400);
            assertThat(responses.stream().filter(r -> r.getStatus() == 201).findFirst().orElseThrow().getContentAsString())
                    .contains("PENDING_APPROVAL").doesNotContain("accessToken", "refreshToken", "mfaToken");
        } finally {
            executor.shutdownNow();
        }
        var verifier = ArgumentCaptor.forClass(String.class);
        verify(google).exchange(eq("test-code"), verifier.capture(), eq(attempt.nonce()));
        assertThat(Base64.getUrlEncoder().withoutPadding().encodeToString(GoogleAuthorizationAttempts.digest(verifier.getValue())))
                .isEqualTo(attempt.challenge());
        String stored = jdbc.queryForObject("select email from federated_identities where provider_subject_id = ?", String.class, sub);
        assertThat(stored).isNotBlank().isNotEqualTo(email);
        String audit = jdbc.queryForObject("""
                select a.diff_data::text from federated_identities_aud a join federated_identities f on f.id = a.id
                where f.provider_subject_id = ? and a.rev_type = 'INSERT'
                """, String.class, sub);
        assertThat(audit).contains("[PII_MASKED]").doesNotContain(email, sub);
        assertThat(callback(start()).getStatus()).isEqualTo(403);
    }

    @Test
    void expiredAttemptsAndMalformedCallbacksAreRejectedWithoutExchangingOrEchoingCredentials() throws Exception {
        Attempt attempt = start();
        String digest = Base64.getUrlEncoder().withoutPadding().encodeToString(
                GoogleAuthorizationAttempts.digest(attempt.state() + "." + attempt.cookie().getValue()));
        String key = "auth:google:attempt:" + digest;
        assertThat(redis.getExpire(key)).isBetween(1L, 300L);
        redis.expireAt(key, Date.from(Instant.EPOCH));
        assertThat(callback(attempt).getStatus()).isEqualTo(400);
        mvc.perform(post(START + "/callback").contentType("application/json")
                        .content("{\"code\":\"private-code\",\"state\":\"private-state\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("private-state"))));
        mvc.perform(post(START + "/callback").contentType("application/json").content("{\"code\":private-code}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("private-code"))));
        verifyNoInteractions(google);
    }

    @Test
    void activeAccountsUseSharedSessionAndMfaGate() throws Exception {
        for (boolean mfa : new boolean[]{false, true}) {
            User user = new User();
            user.setEmail(UUID.randomUUID() + "@gmail.com");
            user.setPasswordHash("not-a-password");
            user.setFirstName("Test");
            user.setLastName("Member");
            user.setTwoFactorEnabled(mfa);
            users.saveAndFlush(user);
            when(google.exchange(eq("test-code"), anyString(), anyString())).thenReturn(new GoogleOidcClient.Profile(
                    UUID.randomUUID().toString(), user.getEmail(), "Google", "Member", true));
            var response = callback(start());
            assertThat(response.getStatus()).isEqualTo(200);
            if (mfa) {
                assertThat(response.getContentAsString()).contains("MFA_REQUIRED", "mfaToken")
                        .doesNotContain("accessToken", "refreshToken");
            } else {
                assertThat(response.getContentAsString()).contains("accessToken", "refreshToken")
                        .doesNotContain(user.getId().toString());
            }
        }
    }

    private Attempt start() throws Exception {
        var response = mvc.perform(get(START).secure(true)).andExpect(status().isFound())
                .andExpect(header().string("Cache-Control", "no-store")).andReturn().getResponse();
        String location = response.getHeader("Location");
        assertThat(location).startsWith("https://accounts.google.com/o/oauth2/v2/auth?")
                .contains("code_challenge_method=S256", "code_challenge=", "nonce=").doesNotContain("test-secret");
        String header = response.getHeader("Set-Cookie");
        assertThat(header).contains("HttpOnly", "SameSite=Lax", "Secure", "Max-Age=300");
        String[] pair = header.split(";", 2)[0].split("=", 2);
        var params = UriComponentsBuilder.fromUriString(location).build().getQueryParams();
        return new Attempt(new Cookie(pair[0], pair[1]), params.getFirst("state"), params.getFirst("nonce"),
                params.getFirst("code_challenge"));
    }

    private org.springframework.mock.web.MockHttpServletResponse callback(Attempt attempt) throws Exception {
        return mvc.perform(post(START + "/callback").secure(true).cookie(attempt.cookie())
                .contentType("application/json").content(attempt.body())).andReturn().getResponse();
    }

    private record Attempt(Cookie cookie, String state, String nonce, String challenge) {
        String body() { return "{\"code\":\"test-code\",\"state\":\"" + state + "\"}"; }
    }
}
