package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.finflow.core.audit.AuditCoverageRegistry;
import com.finflow.modules.admin.audit.AuditProjection;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AdminAccessMatrixTest extends AdminFixtures {
    private static final String BASE = "/api/v1/admin";

    @Autowired private JdbcTemplate jdbc;
    @Autowired private AuditCoverageRegistry auditRegistry;

    @Test
    void enforcesPrivilegeMatrixInactiveActorsNoStoreAndThreeStrikeRevocationOnEveryGeneratedEndpoint() throws Exception {
        var superAdmin = superAdmin();
        UUID superAdminId = sessions.getReferenceSession(superAdmin.id()).orElseThrow().getUserId();

        var applicant = registerApplicant("Pending", "Applicant");
        var member = registerApplicant("Ordinary", "Member");
        approve(superAdmin, member);
        var memberSession = signIn(member);

        var target = registerApplicant("Matrix", "Target");
        approve(superAdmin, target);

        String regRef = pendingRegistrationRef(superAdmin, "Pending", "Applicant");
        String targetRef = searchAccountRef(superAdmin, target.email());

        // 1. Unauthenticated -> 401 across ALL 14 generated Admin endpoints + 2 Auth continuation endpoints
        mvc.perform(get(BASE + "/overview")).andExpect(status().isUnauthorized());
        mvc.perform(get(BASE + "/registrations")).andExpect(status().isUnauthorized());
        mvc.perform(get(BASE + "/registrations/{ref}", regRef)).andExpect(status().isUnauthorized());
        mvc.perform(put(BASE + "/registrations/{ref}/decision", regRef)
                .contentType(APPLICATION_JSON).content("{\"outcome\":\"APPROVED\"}")).andExpect(status().isUnauthorized());
        mvc.perform(post(BASE + "/accounts/search")
                .contentType(APPLICATION_JSON).content("{}")).andExpect(status().isUnauthorized());
        mvc.perform(get(BASE + "/accounts/{ref}", targetRef)).andExpect(status().isUnauthorized());
        mvc.perform(post(BASE + "/accounts/{ref}/suspend", targetRef)
                .contentType(APPLICATION_JSON).content("{\"expectedRevision\":\"1\"}")).andExpect(status().isUnauthorized());
        mvc.perform(post(BASE + "/accounts/{ref}/reinstate", targetRef)
                .contentType(APPLICATION_JSON).content("{\"expectedRevision\":\"1\"}")).andExpect(status().isUnauthorized());
        mvc.perform(post(BASE + "/accounts/{ref}/deletion", targetRef)
                .contentType(APPLICATION_JSON).content("{\"expectedRevision\":\"1\",\"confirmed\":true}")).andExpect(status().isUnauthorized());
        mvc.perform(get(BASE + "/audit/sources")).andExpect(status().isUnauthorized());
        mvc.perform(get(BASE + "/audit/revisions")).andExpect(status().isUnauthorized());
        mvc.perform(get(BASE + "/audit/revisions/{ref}", "v1-invalid")).andExpect(status().isUnauthorized());
        mvc.perform(get(BASE + "/configuration/authentication")).andExpect(status().isUnauthorized());
        mvc.perform(put(BASE + "/configuration/authentication")
                .contentType(APPLICATION_JSON).content("{\"expectedRevision\":\"0\",\"sessionLifetimeMinutes\":30,\"twoFactorMode\":\"OPTIONAL\"}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/mfa/enrollment/setup")
                .contentType(APPLICATION_JSON).content("{\"enrollmentToken\":\"invalid\"}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(AUTH + "/mfa/enrollment/confirm")
                .contentType(APPLICATION_JSON).content("{\"enrollmentToken\":\"invalid\",\"code\":\"123456\"}"))
                .andExpect(status().isUnauthorized());

        // 2. Member missing privileges -> 403 on all 14 Admin endpoints with zero mutations
        for (var req : List.of(
                get(BASE + "/overview"),
                get(BASE + "/registrations"),
                get(BASE + "/registrations/{ref}", regRef),
                put(BASE + "/registrations/{ref}/decision", regRef).contentType(APPLICATION_JSON).content("{\"outcome\":\"APPROVED\"}"),
                post(BASE + "/accounts/search").contentType(APPLICATION_JSON).content("{}"),
                get(BASE + "/accounts/{ref}", targetRef),
                post(BASE + "/accounts/{ref}/suspend", targetRef).contentType(APPLICATION_JSON).content("{\"expectedRevision\":\"1\"}"),
                post(BASE + "/accounts/{ref}/reinstate", targetRef).contentType(APPLICATION_JSON).content("{\"expectedRevision\":\"1\"}"),
                post(BASE + "/accounts/{ref}/deletion", targetRef).contentType(APPLICATION_JSON).content("{\"expectedRevision\":\"1\",\"confirmed\":true}"),
                get(BASE + "/audit/sources"),
                get(BASE + "/audit/revisions"),
                get(BASE + "/audit/revisions/{ref}", targetRef),
                get(BASE + "/configuration/authentication"),
                put(BASE + "/configuration/authentication").contentType(APPLICATION_JSON)
                        .content("{\"expectedRevision\":\"0\",\"sessionLifetimeMinutes\":30,\"twoFactorMode\":\"OPTIONAL\"}"))) {
            mvc.perform(req.header(AUTHORIZATION, memberSession.authorization()))
                    .andExpect(status().isForbidden())
                    .andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                    .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));
        }

        // Verify zero mutations leaked after denied calls
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, applicant.id()))
                .isEqualTo("PENDING_APPROVAL");
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, target.id()))
                .isEqualTo("ACTIVE");

        // 3. Write privileges WITHOUT matching read prerequisite are still denied 403
        var writeOnly = registerApplicant("WriteOnly", "NoRead");
        approve(superAdmin, writeOnly);
        grantPrivilege(writeOnly, superAdminId, "ADMIN:REGISTRATION_DECIDE");
        grantPrivilege(writeOnly, superAdminId, "ADMIN:ACCOUNT_SUSPEND");
        grantPrivilege(writeOnly, superAdminId, "ADMIN:ACCOUNT_REINSTATE");
        grantPrivilege(writeOnly, superAdminId, "ADMIN:ACCOUNT_DELETE");
        grantPrivilege(writeOnly, superAdminId, "ADMIN:CONFIG_WRITE");
        var writeOnlySession = signIn(writeOnly);

        mvc.perform(put(BASE + "/registrations/{ref}/decision", regRef)
                .header(AUTHORIZATION, writeOnlySession.authorization())
                .contentType(APPLICATION_JSON).content("{\"outcome\":\"APPROVED\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(post(BASE + "/accounts/{ref}/suspend", targetRef)
                .header(AUTHORIZATION, writeOnlySession.authorization())
                .contentType(APPLICATION_JSON).content("{\"expectedRevision\":\"1\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(put(BASE + "/configuration/authentication")
                .header(AUTHORIZATION, writeOnlySession.authorization())
                .contentType(APPLICATION_JSON)
                .content("{\"expectedRevision\":\"0\",\"sessionLifetimeMinutes\":30,\"twoFactorMode\":\"OPTIONAL\"}"))
                .andExpect(status().isForbidden());

        // 4. Three consecutive protected-reference decode failures revoke operator session immediately
        var strikeOperator = registerApplicant("Strike", "Operator");
        approve(superAdmin, strikeOperator);
        grantPrivilege(strikeOperator, superAdminId, "ADMIN:ACCOUNT_READ");
        grantPrivilege(strikeOperator, superAdminId, "ADMIN:AUDIT_READ");
        var strikeSession = signIn(strikeOperator);
        String validStrikeTarget = searchAccountRef(strikeSession, target.email());
        mvc.perform(get(BASE + "/accounts/{ref}", validStrikeTarget)
                        .header(AUTHORIZATION, strikeSession.authorization()))
                .andExpect(status().isOk());

        for (int attempt = 1; attempt <= 2; attempt++) {
            mvc.perform(get(BASE + "/accounts/{ref}", targetRef) // wrong session ref!
                            .header(AUTHORIZATION, strikeSession.authorization()))
                    .andExpect(status().is(449))
                    .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));
        }
        // Third consecutive decode failure revokes the session immediately and returns 401
        mvc.perform(get(BASE + "/accounts/{ref}", targetRef)
                        .header(AUTHORIZATION, strikeSession.authorization()))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));
        // Session is now revoked even when sending the previously valid reference!
        mvc.perform(get(BASE + "/accounts/{ref}", validStrikeTarget)
                        .header(AUTHORIZATION, strikeSession.authorization()))
                .andExpect(status().isUnauthorized());

        // 5. Inactive/suspended operator cannot use previously issued Admin session
        var suspendedOperator = registerApplicant("Suspended", "Operator");
        approve(superAdmin, suspendedOperator);
        grantPrivilege(suspendedOperator, superAdminId, "ADMIN:ACCOUNT_READ");
        var suspendedSession = signIn(suspendedOperator);
        String suspendedOpRef = searchAccountRef(superAdmin, suspendedOperator.email());
        var suspendedOpDetail = json.readTree(mvc.perform(get(BASE + "/accounts/{ref}", suspendedOpRef)
                .header(AUTHORIZATION, superAdmin.authorization())).andReturn().getResponse().getContentAsString());
        mvc.perform(post(BASE + "/accounts/{ref}/suspend", suspendedOpRef)
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("expectedRevision", suspendedOpDetail.path("revision").asText()))))
                .andExpect(status().isOk());
        mvc.perform(get(BASE + "/accounts/{ref}", targetRef)
                        .header(AUTHORIZATION, suspendedSession.authorization()))
                .andExpect(status().isUnauthorized());

        // 6. Cross-privilege isolation (AUDIT_READ only cannot access other Admin operations) and token-type isolation
        var auditor = registerApplicant("Auditor", "Only");
        approve(superAdmin, auditor);
        grantPrivilege(auditor, superAdminId, "ADMIN:AUDIT_READ");
        var auditorSession = signIn(auditor);
        mvc.perform(get(BASE + "/audit/sources").header(AUTHORIZATION, auditorSession.authorization()))
                .andExpect(status().isOk());
        for (var forbidden : List.of(
                get(BASE + "/overview"),
                get(BASE + "/registrations"),
                post(BASE + "/accounts/search").contentType(APPLICATION_JSON).content("{}"),
                get(BASE + "/configuration/authentication"))) {
            mvc.perform(forbidden.header(AUTHORIZATION, auditorSession.authorization()))
                    .andExpect(status().isForbidden())
                    .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));
        }

        // Standard access token must be rejected if presented as an MFA enrollment continuation token
        mvc.perform(post(AUTH + "/mfa/enrollment/setup")
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("enrollmentToken", memberSession.accessToken()))))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));
        mvc.perform(post(AUTH + "/mfa/enrollment/confirm")
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of(
                                "enrollmentToken", memberSession.accessToken(),
                                "code", "123456"))))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));
    }

    @Test
    void everyRegisteredAuditSourceIsExposedAndInspectableWithoutDisclosingRawSchemaOrIds() throws Exception {
        var superAdmin = superAdmin();
        OffsetDateTime ts = OffsetDateTime.of(2026, 8, 1, 10, 0, 0, 0, ZoneOffset.UTC);
        String actor = "v1:" + "M".repeat(43);

        // Seed synthetic rows in any shadow table not already exercised so every registered source has >= 1 row
        jdbc.update("""
                INSERT INTO federated_identities_aud (id, rev_type, diff_data, modified_by, rev_timestamp)
                VALUES (?, 'INSERT', '{"email":{"old":null,"new":"[PII_MASKED]"},"provider":{"old":null,"new":"GOOGLE"}}', ?, ?)
                """, UUID.randomUUID(), actor, ts);
        jdbc.update("""
                INSERT INTO user_totp_credentials_aud (id, rev_type, diff_data, modified_by, rev_timestamp)
                VALUES (?, 'INSERT', '{"secret":{"old":null,"new":"[SECRET_MASKED]"}}', ?, ?)
                """, UUID.randomUUID(), actor, ts);
        jdbc.update("""
                INSERT INTO admin_authentication_policy_aud (entity_id, rev_type, diff_data, modified_by, rev_timestamp)
                VALUES ('1', 'INSERT', '{"after":{"session_lifetime_minutes":30,"two_factor_mode":"OPTIONAL","enforcement_generation":1,"revision":1}}'::jsonb, ?, ?)
                """, actor, ts);

        JsonNode sources = json.readTree(mvc.perform(get(BASE + "/audit/sources")
                        .header(AUTHORIZATION, superAdmin.authorization()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());

        int totalMapped = 0;
        for (JsonNode src : sources) {
            totalMapped += src.path("entityTypes").size();
        }
        assertThat(totalMapped).isEqualTo(auditRegistry.allTables().size());

        for (var table : auditRegistry.allTables()) {
            var template = AuditProjection.resolveTemplate(table);
            JsonNode page = json.readTree(mvc.perform(get(BASE + "/audit/revisions")
                            .param("module", template.module())
                            .param("entityType", template.entityType())
                            .param("size", "5")
                            .header(AUTHORIZATION, superAdmin.authorization()))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString());
            if (!page.path("items").isEmpty()) {
                String ref = page.path("items").get(0).path("revisionRef").asText();
                String detailBody = mvc.perform(get(BASE + "/audit/revisions/{ref}", ref)
                                .header(AUTHORIZATION, superAdmin.authorization()))
                        .andExpect(status().isOk())
                        .andReturn().getResponse().getContentAsString();
                assertThat(detailBody).doesNotContain(table.shadowTable(), table.domainTable());
            }
        }
    }

    private void grantPrivilege(Account account, UUID grantorId, String privilegeCode) {
        UUID requestId = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO rbac_requests (id, requester_id, privilege_code, reason, status, reviewer_id, decided_at)
                VALUES (?, ?, ?, 'Matrix test grant', 'APPROVED', ?, now())
                """, requestId, account.id(), privilegeCode, grantorId);
        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, request_id)
                VALUES (?, ?, 'REQUEST', ?)
                ON CONFLICT DO NOTHING
                """, account.id(), privilegeCode, requestId);
    }

    private String pendingRegistrationRef(Session operator, String firstName, String lastName) throws Exception {
        String expectedName = firstName + " " + lastName;
        String cursor = null;
        do {
            var req = get(BASE + "/registrations").param("size", "50").header(AUTHORIZATION, operator.authorization());
            if (cursor != null) req.param("cursor", cursor);
            JsonNode page = json.readTree(mvc.perform(req).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
            for (JsonNode item : page.path("items")) {
                if (expectedName.equals(item.path("applicantName").asText())) {
                    return item.path("registrationRef").asText();
                }
            }
            cursor = page.hasNonNull("nextCursor") ? page.path("nextCursor").asText() : null;
        } while (cursor != null);
        throw new AssertionError("Registration not found for " + expectedName);
    }

    private String searchAccountRef(Session operator, String email) throws Exception {
        JsonNode page = json.readTree(mvc.perform(post(BASE + "/accounts/search")
                        .header(AUTHORIZATION, operator.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("mode", "REGISTERED_EMAIL", "term", email))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        return page.path("items").get(0).path("accountRef").asText();
    }
}
