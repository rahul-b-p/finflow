package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuditTrailContractTest extends AdminFixtures {
    private static final String SOURCES = "/api/v1/admin/audit/sources";
    private static final String REVISIONS = "/api/v1/admin/audit/revisions";

    @Autowired private JdbcTemplate jdbc;

    @Test
    void enforcesPrivilegeBoundariesNoStoreAndOpaqueSourceCatalog() throws Exception {
        var superAdmin = superAdmin();
        var member = registerApplicant();
        approve(superAdmin, member);
        var memberSession = signIn(member);
        var reviewer = signIn(provisionReviewer(superAdmin));

        // Unauthenticated
        mvc.perform(get(SOURCES)).andExpect(status().isUnauthorized());
        mvc.perform(get(REVISIONS)).andExpect(status().isUnauthorized());
        mvc.perform(get(REVISIONS + "/v1:invalid")).andExpect(status().isUnauthorized());

        // Member without audit privilege
        mvc.perform(get(SOURCES).header(AUTHORIZATION, memberSession.authorization())).andExpect(status().isForbidden());
        mvc.perform(get(REVISIONS).header(AUTHORIZATION, memberSession.authorization())).andExpect(status().isForbidden());

        // Registration + Account reviewer without ADMIN:AUDIT_READ must still be denied on audit endpoints
        UUID superAdminUserId = sessions.getReferenceSession(superAdmin.id()).orElseThrow().getUserId();
        var limitedAdmin = registerApplicant("NoAudit", "Reviewer");
        approve(superAdmin, limitedAdmin);
        grantPrivilege(limitedAdmin, superAdminUserId, "ADMIN:REGISTRATION_READ");
        grantPrivilege(limitedAdmin, superAdminUserId, "ADMIN:ACCOUNT_READ");
        var limitedSession = signIn(limitedAdmin);
        mvc.perform(get(SOURCES).header(AUTHORIZATION, limitedSession.authorization())).andExpect(status().isForbidden());
        mvc.perform(get(REVISIONS).header(AUTHORIZATION, limitedSession.authorization())).andExpect(status().isForbidden());

        // Dedicated ADMIN:AUDIT_READ-only operator succeeds on sources, list, and detail
        var auditor = registerApplicant("Audit", "Reader");
        approve(superAdmin, auditor);
        grantPrivilege(auditor, superAdminUserId, "ADMIN:AUDIT_READ");
        var auditorSession = signIn(auditor);

        ResultActions sourcesResult = mvc.perform(get(SOURCES).header(AUTHORIZATION, auditorSession.authorization()))
                .andExpect(status().isOk())
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store")))
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON));
        String sourcesBody = sourcesResult.andReturn().getResponse().getContentAsString();
        assertThat(sourcesBody).doesNotContain("_aud", "users", "federated_identities", "rbac_requests");

        JsonNode sources = json.readTree(sourcesBody);
        assertThat(sources).extracting(node -> node.path("module").asText())
                .contains("FOUNDATION", "AUTH", "RBAC", "ADMIN");

        JsonNode page = ok(mvc.perform(get(REVISIONS).header(AUTHORIZATION, auditorSession.authorization()))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store"))));
        String firstRevisionRef = page.path("items").get(0).path("revisionRef").asText();
        assertThat(firstRevisionRef).startsWith("id_v1_");

        ok(mvc.perform(get(REVISIONS + "/{ref}", firstRevisionRef)
                        .header(AUTHORIZATION, auditorSession.authorization()))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store"))))
                .path("revisionRef").asText();

        // Cross-session and wrong-purpose refs fail with 449 without leaking the ciphertext
        problem(mvc.perform(get(REVISIONS + "/{ref}", firstRevisionRef)
                        .header(AUTHORIZATION, superAdmin.authorization())), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(firstRevisionRef))));
        problem(mvc.perform(get(REVISIONS + "/{ref}", firstRevisionRef)
                        .header(AUTHORIZATION, limitedSession.authorization())), 403, "ACCESS_DENIED");
    }

    @Test
    void validatesFiltersUtcCalendarBoundariesAndScopeBoundCursors() throws Exception {
        var superAdmin = superAdmin();

        // entityType without module or mismatched module or unknown module -> 400
        problem(mvc.perform(get(REVISIONS).param("entityType", "ACCOUNT")
                .header(AUTHORIZATION, superAdmin.authorization())), 400, "VALIDATION_FAILED");
        problem(mvc.perform(get(REVISIONS).param("module", "AUTH").param("entityType", "ACCOUNT")
                .header(AUTHORIZATION, superAdmin.authorization())), 400, "VALIDATION_FAILED");
        problem(mvc.perform(get(REVISIONS).param("module", "UNKNOWN")
                .header(AUTHORIZATION, superAdmin.authorization())), 400, "VALIDATION_FAILED");
        problem(mvc.perform(get(REVISIONS).param("from", "2026-06-15").param("to", "2026-06-14")
                .header(AUTHORIZATION, superAdmin.authorization())), 400, "VALIDATION_FAILED");
        problem(mvc.perform(get(REVISIONS).param("module", "   ")
                .header(AUTHORIZATION, superAdmin.authorization())), 400, "VALIDATION_FAILED");

        // Seed two synthetic revisions with distinct UTC calendar dates and exact filterable attributes
        String actorA = "v1:" + "A".repeat(43);
        String actorB = "v1:" + "B".repeat(43);
        String ipA = "198.51.100.0/24";
        String ipB = "2001:db8:42::/48";
        UUID entityId = UUID.randomUUID();
        OffsetDateTime endOfJun15 = OffsetDateTime.of(2026, 6, 15, 23, 59, 59, 900_000_000, ZoneOffset.UTC);
        OffsetDateTime startOfJun16 = OffsetDateTime.of(2026, 6, 16, 0, 0, 0, 0, ZoneOffset.UTC);

        jdbc.update("""
                INSERT INTO users_aud (id, rev_type, diff_data, modified_by, ip_address, rev_timestamp)
                VALUES (?, 'INSERT', '{"status":{"old":null,"new":"ACTIVE"}}', ?, ?, ?),
                       (?, 'UPDATE', '{"status":{"old":"ACTIVE","new":"SUSPENDED"}}', ?, ?, ?),
                       (?, 'DELETE', '{"status":{"old":"SUSPENDED","new":null}}', ?, ?, ?)
                """,
                entityId, actorA, ipA, endOfJun15,
                entityId, actorA, ipA, endOfJun15.minusMinutes(1),
                entityId, actorB, ipB, startOfJun16);

        // Combine all 6 filters: module + entityType + actorRef + operation + from + to + maskedIp
        JsonNode filtered = ok(mvc.perform(get(REVISIONS)
                .param("module", "FOUNDATION")
                .param("entityType", "ACCOUNT")
                .param("actorRef", actorA)
                .param("operation", "INSERT")
                .param("from", "2026-06-15")
                .param("to", "2026-06-15")
                .param("maskedIp", ipA)
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(filtered.path("items")).hasSize(1);
        JsonNode matched = filtered.path("items").get(0);
        assertThat(matched.path("module").asText()).isEqualTo("FOUNDATION");
        assertThat(matched.path("entityType").asText()).isEqualTo("ACCOUNT");
        assertThat(matched.path("operation").asText()).isEqualTo("INSERT");
        assertThat(matched.path("actorRef").asText()).isEqualTo(actorA);
        assertThat(matched.path("maskedIp").asText()).isEqualTo(ipA);
        assertThat(matched.path("entityRef").asText()).startsWith("id_v1_").doesNotContain(entityId.toString());

        // Exclusive UTC boundary check: startOfJun16 is NOT on 2026-06-15, IS on 2026-06-16
        JsonNode jun15 = ok(mvc.perform(get(REVISIONS)
                .param("module", "FOUNDATION").param("entityType", "ACCOUNT")
                .param("actorRef", actorB).param("from", "2026-06-15").param("to", "2026-06-15")
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(jun15.path("items")).isEmpty();

        JsonNode jun16 = ok(mvc.perform(get(REVISIONS)
                .param("module", "FOUNDATION").param("entityType", "ACCOUNT")
                .param("actorRef", actorB).param("from", "2026-06-16").param("to", "2026-06-16")
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(jun16.path("items")).hasSize(1);
        assertThat(jun16.path("items").get(0).path("maskedIp").asText()).isEqualTo(ipB);

        // Pagination cursor is scope-bound and rejects changed filters (400) or detail endpoint misuse (449)
        JsonNode page1 = ok(mvc.perform(get(REVISIONS)
                .param("module", "FOUNDATION").param("entityType", "ACCOUNT")
                .param("actorRef", actorA).param("size", "1")
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(page1.path("items")).hasSize(1);
        String cursor = page1.path("nextCursor").asText();
        assertThat(cursor).startsWith("id_v1_");

        problem(mvc.perform(get(REVISIONS)
                .param("module", "FOUNDATION").param("entityType", "ACCOUNT")
                .param("actorRef", actorB).param("size", "1").param("cursor", cursor)
                .header(AUTHORIZATION, superAdmin.authorization())), 400, "VALIDATION_FAILED");

        problem(mvc.perform(get(REVISIONS + "/{ref}", cursor)
                .header(AUTHORIZATION, superAdmin.authorization())), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(cursor))));

        JsonNode page2 = ok(mvc.perform(get(REVISIONS)
                .param("module", "FOUNDATION").param("entityType", "ACCOUNT")
                .param("actorRef", actorA).param("size", "1").param("cursor", cursor)
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(page2.path("items")).hasSize(1);
        assertThat(page2.path("items").get(0).path("operation").asText()).isEqualTo("UPDATE");
    }

    private void grantPrivilege(Account account, UUID grantorId, String privilegeCode) {
        UUID requestId = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO rbac_requests (id, requester_id, privilege_code, reason, status, reviewer_id, decided_at)
                VALUES (?, ?, ?, 'Audit test grant', 'APPROVED', ?, now())
                """, requestId, account.id(), privilegeCode, grantorId);
        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, request_id)
                VALUES (?, ?, 'REQUEST', ?)
                ON CONFLICT DO NOTHING
                """, account.id(), privilegeCode, requestId);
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
