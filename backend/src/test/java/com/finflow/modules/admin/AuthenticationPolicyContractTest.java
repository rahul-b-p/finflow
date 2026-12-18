package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.finflow.core.crypto.TotpUtils;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;

import java.net.URI;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.http.HttpHeaders.RETRY_AFTER;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuthenticationPolicyContractTest extends AdminFixtures {
    private static final String CONFIG = "/api/v1/admin/configuration/authentication";
    private static final String ENROLL_SETUP = AUTH + "/mfa/enrollment/setup";
    private static final String ENROLL_CONFIRM = AUTH + "/mfa/enrollment/confirm";

    @Autowired private JdbcTemplate jdbc;
    @Autowired private TotpUtils totp;

    @Test
    void enforcesReaderEditorPrerequisitesValidationVersionCheckAndNoOpSkipping() throws Exception {
        var superAdmin = superAdmin();
        UUID superAdminId = sessions.getReferenceSession(superAdmin.id()).orElseThrow().getUserId();

        var member = registerApplicant("Member", "Only");
        approve(superAdmin, member);
        var memberSession = signIn(member);

        var reviewer = signIn(provisionReviewer(superAdmin));

        var readerOnly = registerApplicant("Config", "Reader");
        approve(superAdmin, readerOnly);
        grantPrivilege(readerOnly, superAdminId, "ADMIN:CONFIG_READ");
        var readerSession = signIn(readerOnly);

        var writerWithoutRead = registerApplicant("Write", "WithoutRead");
        approve(superAdmin, writerWithoutRead);
        grantPrivilege(writerWithoutRead, superAdminId, "ADMIN:CONFIG_WRITE");
        var writerOnlySession = signIn(writerWithoutRead);

        // Unauthorized & missing privilege denials
        mvc.perform(get(CONFIG)).andExpect(status().isUnauthorized());
        mvc.perform(get(CONFIG).header(AUTHORIZATION, memberSession.authorization())).andExpect(status().isForbidden());
        mvc.perform(get(CONFIG).header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isForbidden());
        mvc.perform(get(CONFIG).header(AUTHORIZATION, writerOnlySession.authorization())).andExpect(status().isForbidden());
        mvc.perform(put(CONFIG).header(AUTHORIZATION, writerOnlySession.authorization())
                .contentType(APPLICATION_JSON)
                .content(saveBody("0", 30, "OPTIONAL"))).andExpect(status().isForbidden());
        mvc.perform(put(CONFIG).header(AUTHORIZATION, readerSession.authorization())
                .contentType(APPLICATION_JSON)
                .content(saveBody("0", 30, "OPTIONAL"))).andExpect(status().isForbidden());

        // Reader succeeds with deployed default & no-store
        JsonNode initial = ok(mvc.perform(get(CONFIG).header(AUTHORIZATION, readerSession.authorization()))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store"))));
        assertThat(initial.path("source").asText()).isEqualTo("DEPLOYED_DEFAULT");
        assertThat(initial.path("revision").asText()).isEqualTo("0");
        assertThat(initial.path("twoFactorMode").asText()).isEqualTo("OPTIONAL");
        assertThat(initial.path("sessionLifetimeMinutes").asInt()).isEqualTo(10080);

        // Validation & stale checks
        problem(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(saveBody("0", 0, "OPTIONAL"))), 400, "VALIDATION_FAILED");
        problem(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(saveBody("0", 1441, "REQUIRED"))), 400, "VALIDATION_FAILED");
        problem(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(saveBody("99", 30, "OPTIONAL"))), 409, "STALE_REVISION");

        // First save writes SAVED revision 1 + INSERT audit row
        JsonNode saved1 = ok(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON).content(saveBody("0", 45, "OPTIONAL")))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store"))));
        assertThat(saved1.path("source").asText()).isEqualTo("SAVED");
        assertThat(saved1.path("revision").asText()).isEqualTo("1");
        assertThat(saved1.path("sessionLifetimeMinutes").asInt()).isEqualTo(45);
        assertThat(saved1.path("twoFactorMode").asText()).isEqualTo("OPTIONAL");

        int auditCountAfterFirst = jdbc.queryForObject("SELECT COUNT(*) FROM admin_authentication_policy_aud", Integer.class);
        assertThat(auditCountAfterFirst).isEqualTo(1);

        // Exact no-op repeat save keeps revision 1 and writes NO new audit row
        JsonNode noop = ok(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(saveBody("1", 45, "OPTIONAL"))));
        assertThat(noop.path("revision").asText()).isEqualTo("1");
        int auditCountAfterNoop = jdbc.queryForObject("SELECT COUNT(*) FROM admin_authentication_policy_aud", Integer.class);
        assertThat(auditCountAfterNoop).isEqualTo(1);

        // Concurrent/stale save on old revision "0" fails 409
        problem(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(saveBody("0", 60, "OPTIONAL"))), 409, "STALE_REVISION");
    }

    @Test
    void enforcesRequiredEnrollmentContinuationProofOnlyAuthorizationCooldownAndNoDisableUnderRequired() throws Exception {
        var superAdmin = superAdmin();
        var applicant = registerApplicant("Enforce", "Mfa");
        approve(superAdmin, applicant);

        ok(mvc.perform(put(CONFIG).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(saveBody("0", 20, "REQUIRED"))));

        // Unenrolled active login yields MFA_ENROLLMENT_REQUIRED with NO session credentials
        JsonNode continuation = ok(login(applicant)
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store"))));
        assertThat(continuation.path("status").asText()).isEqualTo("MFA_ENROLLMENT_REQUIRED");
        assertThat(continuation.hasNonNull("accessToken")).isFalse();
        assertThat(continuation.hasNonNull("refreshToken")).isFalse();
        String enrollmentToken = continuation.path("enrollmentToken").asText();
        assertThat(enrollmentToken).isNotBlank();
        assertThat(continuation.path("expiresIn").asInt()).isPositive();

        // Proof-only token cannot call authenticated endpoints or regular MFA verify
        mvc.perform(post(AUTH + "/logout").header(AUTHORIZATION, "Bearer " + enrollmentToken))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/mfa/setup").header(AUTHORIZATION, "Bearer " + enrollmentToken))
                .andExpect(status().isUnauthorized());
        mvc.perform(get(CONFIG).header(AUTHORIZATION, "Bearer " + enrollmentToken))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/mfa/verify").contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("mfaToken", enrollmentToken, "code", "123456"))))
                .andExpect(status().isUnauthorized());

        // Access token / missing token cannot call enrollment endpoints
        mvc.perform(post(ENROLL_SETUP).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", superAdmin.accessToken()))))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", superAdmin.accessToken(), "code", "123456"))))
                .andExpect(status().isUnauthorized());

        // Begin enrollment returns otpauth URI + no-store (secret/URI still usable to derive code)
        JsonNode setupRes = ok(mvc.perform(post(ENROLL_SETUP).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", enrollmentToken))))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store"))));
        String otpauthUri = setupRes.path("otpauthUri").asText();
        assertThat(otpauthUri).startsWith("otpauth://totp/");
        String secret = extractSecret(otpauthUri);
        String wrongCode = totp.generateCode(secret, System.currentTimeMillis() / 1000L).equals("000000") ? "111111" : "000000";

        // 4 bad codes return 400; 5th returns 429 with Retry-After and invalidates continuation
        for (int i = 0; i < 4; i++) {
            mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                            .content(json.writeValueAsBytes(Map.of("enrollmentToken", enrollmentToken, "code", wrongCode))))
                    .andExpect(status().isBadRequest())
                    .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));
        }
        mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", enrollmentToken, "code", wrongCode))))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(RETRY_AFTER))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));

        // Continuation is dead even with the real code; fresh login is blocked by cooldown (429)
        String validCode = totp.generateCode(secret, System.currentTimeMillis() / 1000L);
        mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", enrollmentToken, "code", validCode))))
                .andExpect(status().isUnauthorized());
        login(applicant).andExpect(status().isTooManyRequests()).andExpect(header().exists(RETRY_AFTER));

        // Clear cooldown key to verify clean completion flow & disable denial under REQUIRED
        UUID applicantId = applicant.id();
        clearMfaCooldown(applicantId);

        JsonNode freshContinuation = ok(login(applicant));
        String freshToken = freshContinuation.path("enrollmentToken").asText();
        JsonNode freshSetup = ok(mvc.perform(post(ENROLL_SETUP).contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("enrollmentToken", freshToken)))));
        String freshSecret = extractSecret(freshSetup.path("otpauthUri").asText());
        String codeNow = totp.generateCode(freshSecret, System.currentTimeMillis() / 1000L);

        JsonNode completed = ok(mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", freshToken, "code", codeNow))))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store"))));
        assertThat(completed.path("status").asText()).isEqualTo("AUTHENTICATED");
        String access = completed.path("accessToken").asText();
        assertThat(access).isNotBlank();
        assertThat(completed.path("expiresIn").asInt()).isBetween(1, 1200);

        // Consumed continuation cannot be replayed
        mvc.perform(post(ENROLL_CONFIRM).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", freshToken, "code", codeNow))))
                .andExpect(status().isUnauthorized());

        // MFA cannot be disabled while policy is REQUIRED
        mvc.perform(post(AUTH + "/mfa/disable")
                        .header(AUTHORIZATION, "Bearer " + access)
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("password", PASSWORD, "code", codeNow))))
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON));
    }

    @Autowired private org.springframework.data.redis.core.StringRedisTemplate redis;

    private void clearMfaCooldown(UUID userId) {
        redis.delete("auth:mfa:cooldown:" + userId);
    }

    private void grantPrivilege(Account account, UUID grantorId, String privilegeCode) {
        UUID requestId = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO rbac_requests (id, requester_id, privilege_code, reason, status, reviewer_id, decided_at)
                VALUES (?, ?, ?, 'Config contract grant', 'APPROVED', ?, now())
                """, requestId, account.id(), privilegeCode, grantorId);
        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, request_id)
                VALUES (?, ?, 'REQUEST', ?)
                ON CONFLICT DO NOTHING
                """, account.id(), privilegeCode, requestId);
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
        throw new AssertionError("Missing secret in URI: " + otpauthUri);
    }

    private JsonNode ok(ResultActions actions) throws Exception {
        String body = actions.andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON))
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }

    private ResultActions problem(ResultActions actions, int status, String code) throws Exception {
        return actions.andExpect(status().is(status))
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value(code));
    }
}
