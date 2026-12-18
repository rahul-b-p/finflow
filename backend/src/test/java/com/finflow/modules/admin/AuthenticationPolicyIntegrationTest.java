package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.finflow.core.crypto.TotpUtils;
import com.finflow.modules.auth.service.GoogleOidcTestSupport;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@Import(GoogleOidcTestSupport.class)
class AuthenticationPolicyIntegrationTest extends AdminFixtures {
    private static final String CONFIG = "/api/v1/admin/configuration/authentication";
    private static final String GOOGLE = AUTH + "/oauth2/google";
    private static final String ENROLL_SETUP = AUTH + "/mfa/enrollment/setup";
    private static final String ENROLL_CONFIRM = AUTH + "/mfa/enrollment/confirm";

    @Autowired private JdbcTemplate jdbc;
    @Autowired private StringRedisTemplate redis;
    @Autowired private TotpUtils totp;
    @Autowired private GoogleOidcTestSupport.Stub googleStub;

    @Test
    void enforcesExistingNewLegacySessionsGoogleFlowNoRevivalDeadlineCapAndConcurrency() throws Exception {
        var initialAdmin = superAdmin();

        // Pre-create and approve test accounts, then enable MFA on bootstrap operator so admin controls stay live across REQUIRED
        var unverifiedUser = registerApplicant("Pre", "Unverified");
        approve(initialAdmin, unverifiedUser);
        var unverifiedSession = signIn(unverifiedUser);

        var verifiedUser = registerApplicant("Pre", "Verified");
        approve(initialAdmin, verifiedUser);
        var verifiedTemp = signIn(verifiedUser);
        String verifiedSecret = enableMfaForSession(verifiedTemp.accessToken());
        mvc.perform(post(AUTH + "/logout").header(AUTHORIZATION, verifiedTemp.authorization()))
                .andExpect(status().isOk());
        JsonNode challenge = ok(login(verifiedUser));
        assertThat(challenge.path("status").asText()).isEqualTo("MFA_REQUIRED");
        String verifiedCode = totp.generateCode(verifiedSecret, System.currentTimeMillis() / 1000L);
        JsonNode verifiedAuth = ok(mvc.perform(post(AUTH + "/mfa/verify").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("mfaToken", challenge.path("mfaToken").asText(), "code", verifiedCode)))));
        String verifiedAccess = verifiedAuth.path("accessToken").asText();
        String verifiedRefresh = verifiedAuth.path("refreshToken").asText();

        var legacyUser = registerApplicant("Legacy", "Session");
        approve(initialAdmin, legacyUser);
        var legacySigned = signIn(legacyUser);
        stripPolicyFieldsFromRedisSession(legacySigned.id());

        var googleUser = registerApplicant("Google", "Enforce");
        approve(initialAdmin, googleUser);

        String adminSecret = enableMfaForSession(initialAdmin.accessToken());
        JsonNode adminChallenge = ok(mvc.perform(post(AUTH + "/login").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("email", ADMIN_EMAIL, "password", PASSWORD)))));
        JsonNode adminVerified = ok(mvc.perform(post(AUTH + "/mfa/verify").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of(
                        "mfaToken", adminChallenge.path("mfaToken").asText(),
                        "code", totp.generateCode(adminSecret, System.currentTimeMillis() / 1000L))))));
        String superAdminBearer = "Bearer " + adminVerified.path("accessToken").asText();

        // Move policy from DEPLOYED_DEFAULT -> SAVED (5 min, REQUIRED) advancing enforcement generation to 2
        JsonNode requiredPolicy = ok(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdminBearer)
                .contentType(APPLICATION_JSON).content(saveBody("0", 5, "REQUIRED"))));
        assertThat(requiredPolicy.path("revision").asText()).isEqualTo("1");

        // Earlier unverified bootstrap admin session is ALSO rejected immediately under REQUIRED
        mvc.perform(get(CONFIG).header(AUTHORIZATION, initialAdmin.authorization()))
                .andExpect(status().isUnauthorized());

        // Unverified and legacy sessions are rejected IMMEDIATELY on Bearer GET and refresh
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, unverifiedSession.authorization()))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/refresh").contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("refreshToken", unverifiedSession.refreshToken()))))
                .andExpect(status().isUnauthorized());

        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, legacySigned.authorization()))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/refresh").contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("refreshToken", legacySigned.refreshToken()))))
                .andExpect(status().isUnauthorized());

        // Verified session keeps working AND retains its original lifetime (not shortened to 5m = 300s)
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, "Bearer " + verifiedAccess))
                .andExpect(status().isOk());
        JsonNode verifiedRefreshed = ok(mvc.perform(post(AUTH + "/refresh").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("refreshToken", verifiedRefresh)))));
        assertThat(verifiedRefreshed.path("expiresIn").asInt()).isEqualTo(900);
        verifiedAccess = verifiedRefreshed.path("accessToken").asText();
        verifiedRefresh = verifiedRefreshed.path("refreshToken").asText();

        // Enrolled account cannot disable MFA while policy is REQUIRED
        String codeForDisable = totp.generateCode(verifiedSecret, System.currentTimeMillis() / 1000L);
        mvc.perform(post(AUTH + "/mfa/disable").header(AUTHORIZATION, "Bearer " + verifiedAccess)
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("password", PASSWORD, "code", codeForDisable))))
                .andExpect(status().isForbidden());

        // Google OAuth2 primary proof under REQUIRED forces enrollment continuation before issuing session
        googleStub.expectProfile(UUID.randomUUID().toString(), googleUser.email(), "Google", "User");
        Attempt googleAttempt = startGoogle();
        JsonNode googleRes = ok(mvc.perform(post(GOOGLE + "/callback").secure(true).cookie(googleAttempt.cookie())
                .contentType(APPLICATION_JSON).content(googleAttempt.body())));
        assertThat(googleRes.path("status").asText()).isEqualTo("MFA_ENROLLMENT_REQUIRED");
        assertThat(googleRes.hasNonNull("accessToken")).isFalse();
        String googleEnrollToken = googleRes.path("enrollmentToken").asText();
        JsonNode googleSetup = ok(mvc.perform(post(ENROLL_SETUP).contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("enrollmentToken", googleEnrollToken)))));
        String googleSecret = extractSecret(googleSetup.path("otpauthUri").asText());
        String googleCode = totp.generateCode(googleSecret, System.currentTimeMillis() / 1000L);

        // Concurrent confirm race: only one invocation receives credentials, replay fails 401
        var pool = Executors.newFixedThreadPool(2);
        var barrier = new CountDownLatch(1);
        List<Integer> confirmStatuses;
        String googleAccessToken;
        try {
            var c1 = pool.submit(() -> {
                barrier.await();
                return mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", googleEnrollToken, "code", googleCode))))
                        .andReturn().getResponse();
            });
            var c2 = pool.submit(() -> {
                barrier.await();
                return mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", googleEnrollToken, "code", googleCode))))
                        .andReturn().getResponse();
            });
            barrier.countDown();
            var r1 = c1.get(10, TimeUnit.SECONDS);
            var r2 = c2.get(10, TimeUnit.SECONDS);
            confirmStatuses = List.of(r1.getStatus(), r2.getStatus());
            var winner = r1.getStatus() == 200 ? r1 : r2;
            JsonNode winnerJson = json.readTree(winner.getContentAsString());
            assertThat(winnerJson.path("expiresIn").asInt()).isLessThanOrEqualTo(300);
            googleAccessToken = winnerJson.path("accessToken").asText();
        } finally {
            pool.shutdownNow();
        }
        long winners = confirmStatuses.stream().filter(s -> s == 200).count();
        long rejected = confirmStatuses.stream().filter(s -> s == 401 || s == 409).count();
        assertThat(winners).isEqualTo(1);
        assertThat(rejected).isEqualTo(1);
        // Any subsequent replay with the consumed continuation fails 401
        mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", googleEnrollToken, "code", googleCode))))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, "Bearer " + googleAccessToken))
                .andExpect(status().isOk());

        // Revert REQUIRED -> OPTIONAL (1 minute lifetime): earlier unverified sessions are NOT revived
        ok(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdminBearer)
                .contentType(APPLICATION_JSON).content(saveBody("1", 1, "OPTIONAL"))));

        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, unverifiedSession.authorization()))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/refresh").contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("refreshToken", unverifiedSession.refreshToken()))))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, legacySigned.authorization()))
                .andExpect(status().isUnauthorized());

        // Enrolled account in OPTIONAL still gets MFA_REQUIRED on sign-in, and can now disable MFA
        ok(login(verifiedUser)).path("mfaToken").asText();
        String disableCode = totp.generateCode(verifiedSecret, System.currentTimeMillis() / 1000L);
        mvc.perform(post(AUTH + "/mfa/disable").header(AUTHORIZATION, "Bearer " + verifiedAccess)
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("password", PASSWORD, "code", disableCode))))
                .andExpect(status().isOk());

        // Unenrolled account under OPTIONAL receives a direct session capped to 1 minute without shortening longer session index
        var shortSession = signIn(unverifiedUser);
        String userIndexKey = "auth:user_sessions:" + unverifiedUser.id();
        assertThat(redis.getExpire(userIndexKey, TimeUnit.SECONDS)).isGreaterThan(1_000L);
        JsonNode refreshedShort = ok(mvc.perform(post(AUTH + "/refresh").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("refreshToken", shortSession.refreshToken())))));
        assertThat(refreshedShort.path("expiresIn").asInt()).isBetween(1, 60);
        assertThat(redis.getExpire(userIndexKey, TimeUnit.SECONDS)).isGreaterThan(1_000L);

        // Expire fixed session deadline in Redis and verify immediate denial on both Bearer and refresh
        forceExpireSessionDeadline(shortSession.id());
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, "Bearer " + refreshedShort.path("accessToken").asText()))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/refresh").contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("refreshToken", refreshedShort.path("refreshToken").asText()))))
                .andExpect(status().isUnauthorized());

        // Audit Trail includes ADMIN:AUTHENTICATION_POLICY events
        JsonNode sources = ok(mvc.perform(get("/api/v1/admin/audit/sources").header(AUTHORIZATION, superAdminBearer)));
        assertThat(sources.toString()).contains("AUTHENTICATION_POLICY");
        JsonNode policyAudit = ok(mvc.perform(get("/api/v1/admin/audit/revisions")
                .param("module", "ADMIN").param("entityType", "AUTHENTICATION_POLICY")
                .header(AUTHORIZATION, superAdminBearer)));
        assertThat(policyAudit.path("items")).hasSize(2);
    }

    private String enableMfaForSession(String accessToken) throws Exception {
        JsonNode setup = ok(mvc.perform(post(AUTH + "/mfa/setup").header(AUTHORIZATION, "Bearer " + accessToken)));
        String secret = setup.path("secret").asText();
        String code = totp.generateCode(secret, System.currentTimeMillis() / 1000L);
        mvc.perform(post(AUTH + "/mfa/confirm").header(AUTHORIZATION, "Bearer " + accessToken)
                        .contentType(APPLICATION_JSON).content(json.writeValueAsBytes(Map.of("code", code))))
                .andExpect(status().isOk());
        return secret;
    }

    private void stripPolicyFieldsFromRedisSession(String sessionId) throws Exception {
        String key = "auth:session:" + sessionId;
        var tree = json.readTree(redis.opsForValue().get(key));
        if (tree instanceof com.fasterxml.jackson.databind.node.ObjectNode obj) {
            obj.remove("mfaVerified");
            obj.remove("policyGeneration");
            obj.remove("expiresAt");
            redis.opsForValue().set(key, json.writeValueAsString(obj));
        }
    }

    private void forceExpireSessionDeadline(String sessionId) throws Exception {
        String key = "auth:session:" + sessionId;
        var tree = json.readTree(redis.opsForValue().get(key));
        if (tree instanceof com.fasterxml.jackson.databind.node.ObjectNode obj) {
            obj.put("expiresAt", Instant.now().minusSeconds(1).toString());
            redis.opsForValue().set(key, json.writeValueAsString(obj));
        }
    }

    private Attempt startGoogle() throws Exception {
        var response = mvc.perform(get(GOOGLE).secure(true)).andExpect(status().isFound()).andReturn().getResponse();
        String location = response.getHeader("Location");
        String[] pair = response.getHeader("Set-Cookie").split(";", 2)[0].split("=", 2);
        var params = UriComponentsBuilder.fromUriString(location).build().getQueryParams();
        return new Attempt(new Cookie(pair[0], pair[1]), params.getFirst("state"));
    }

    private record Attempt(Cookie cookie, String state) {
        String body() { return "{\"code\":\"test-code\",\"state\":\"" + state + "\"}"; }
    }

    private String saveBody(String expectedRevision, int minutes, String mode) throws Exception {
        return json.writeValueAsString(Map.of(
                "expectedRevision", expectedRevision,
                "sessionLifetimeMinutes", minutes,
                "twoFactorMode", mode));
    }

    private static String extractSecret(String otpauthUri) {
        String query = URI.create(otpauthUri).getQuery();
        for (String param : query.split("&")) {
            if (param.startsWith("secret=")) {
                return param.substring("secret=".length());
            }
        }
        throw new AssertionError("Missing secret");
    }

    private JsonNode ok(ResultActions actions) throws Exception {
        String body = actions.andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON))
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }
}
