package com.finflow.modules.rbac;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.security.IdObfuscationService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.*;
import static org.hamcrest.Matchers.*;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
class MemberRequestContractTest extends RbacTestSupport {
    static final String FEATURES = "/api/v1/rbac/me/features";
    static final String REQUESTS = "/api/v1/rbac/me/requests";
    static final String CODE = REQUESTABLE_CAPABILITY.code();
    static final String REASON = "Private business reason 81b15";

    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private ObjectMapper json;
    @Autowired private IdObfuscationService ids;

    @Test
    void showsOnlyMemberFeaturesAndOwnRequestStatus() throws Exception {
        registerRequestableCapability();
        var member = member("feature-owner");
        var other = member("feature-other");
        submit(other, CODE, REASON).andExpect(status().isCreated());

        mvc.perform(get(FEATURES).header(AUTHORIZATION, member.authorization()))
                .andExpect(status().isOk())
                .andExpect(header().string(CACHE_CONTROL, "no-store, private"))
                .andExpect(jsonPath("$[*].privilege", containsInAnyOrder("RBAC:FEATURE_READ", "RBAC:REQUEST_CREATE", CODE)))
                .andExpect(jsonPath("$[?(@.privilege == '" + CODE + "')].accessStatus", contains("AVAILABLE")))
                .andExpect(jsonPath("$[?(@.privilege == '" + CODE + "')].canRequest", contains(true)));
        submit(member, CODE, REASON).andExpect(status().isCreated());
        mvc.perform(get(FEATURES).header(AUTHORIZATION, member.authorization()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.privilege == '" + CODE + "')].accessStatus", contains("REQUESTED")))
                .andExpect(jsonPath("$[?(@.privilege == '" + CODE + "')].canRequest", contains(false)));

        var admin = account("feature-admin", "ACTIVE", "ADMIN", false);
        var withoutBaseline = account("feature-denied", "ACTIVE", "END_USER", false);
        var pending = account("feature-pending", "PENDING_APPROVAL", "END_USER", true);
        for (var path : List.of(FEATURES, REQUESTS)) {
            expectProblem(mvc.perform(get(path)), 401, "INVALID_CREDENTIALS");
            expectProblem(mvc.perform(get(path).header(AUTHORIZATION, admin.authorization())), 403, "ACCESS_DENIED");
            expectProblem(mvc.perform(get(path).header(AUTHORIZATION, withoutBaseline.authorization())), 403, "ACCESS_DENIED");
            expectProblem(mvc.perform(get(path).header(AUTHORIZATION, pending.authorization())), 401, "INVALID_CREDENTIALS");
        }
        expectProblem(submit(admin, CODE, REASON), 403, "ACCESS_DENIED");
        expectProblem(submit(withoutBaseline, CODE, REASON), 403, "ACCESS_DENIED");
    }

    @Test
    void pagesOwnHistoryNewestFirstAndReturnsOnlySessionBoundRequestReferences() throws Exception {
        registerRequestableCapability();
        var member = member("history-owner");
        var other = member("history-other");
        UUID account = sessions.getReferenceSession(member.sessionId()).orElseThrow().getUserId();
        var created = submit(member, CODE, REASON).andExpect(status().isCreated())
                .andExpect(jsonPath("$.feature.privilege").value(CODE))
                .andExpect(jsonPath("$.status").value("REQUESTED"))
                .andExpect(jsonPath("$.submittedAt").isString())
                .andExpect(jsonPath("$.decidedAt").doesNotHaveJsonPath())
                .andExpect(content().string(not(containsString(REASON))))
                .andReturn().getResponse().getContentAsString();
        String ref = json.readTree(created).get("requestRef").asText();
        UUID request = ids.deobfuscateScoped(ref, member.sessionEncryptionKey(), "finflow:rbac:request:v1");
        assertThat(created).doesNotContain(account.toString(), request.toString(), member.sessionId());
        assertThatThrownBy(() -> ids.deobfuscateScoped(ref, member.sessionEncryptionKey(), "finflow:rbac:account:v1"));
        var anotherSession = bearer(account, "history-owner@rbac.example.test", List.of("END_USER"));
        assertThatThrownBy(() -> ids.deobfuscateScoped(ref, anotherSession.sessionEncryptionKey(), "finflow:rbac:request:v1"));

        jdbc.update("""
                UPDATE rbac_requests SET status = 'REJECTED', reviewer_id = ?, decided_at = CURRENT_TIMESTAMP,
                    submitted_at = CURRENT_TIMESTAMP - INTERVAL '1 day' WHERE id = ?
                """, sessions.getReferenceSession(other.sessionId()).orElseThrow().getUserId(), request);
        submit(member, CODE, REASON).andExpect(status().isCreated());
        submit(other, CODE, REASON).andExpect(status().isCreated());

        mvc.perform(get(REQUESTS).param("size", "1").header(AUTHORIZATION, member.authorization()))
                .andExpect(status().isOk()).andExpect(header().string(CACHE_CONTROL, "no-store, private"))
                .andExpect(jsonPath("$.page").value(0)).andExpect(jsonPath("$.hasMore").value(true))
                .andExpect(jsonPath("$.items", hasSize(1))).andExpect(jsonPath("$.items[0].status").value("REQUESTED"));
        mvc.perform(get(REQUESTS).param("size", "1").param("page", "1").header(AUTHORIZATION, member.authorization()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.page").value(1)).andExpect(jsonPath("$.hasMore").value(false))
                .andExpect(jsonPath("$.items", hasSize(1))).andExpect(jsonPath("$.items[0].status").value("REJECTED"))
                .andExpect(jsonPath("$.items[0].decidedAt").isString())
                .andExpect(content().string(not(containsString(REASON))));
        mvc.perform(get(REQUESTS).param("size", "1").param("page", "2").header(AUTHORIZATION, member.authorization()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.hasMore").value(false)).andExpect(jsonPath("$.items").isEmpty());
    }

    @Test
    void rejectsInvalidAlreadyHeldAndDuplicateRequestsWithoutEchoingInputs() throws Exception {
        registerRequestableCapability();
        var member = member("request-conflicts");
        for (var entry : List.of(Map.entry(CODE, " \n\t "), Map.entry(CODE, REASON.repeat(100)),
                Map.entry("NOT_REGISTERED:READ", REASON), Map.entry("RBAC:REQUEST_REVIEW", REASON),
                Map.entry("invalid-code", REASON))) {
            expectProblem(submit(member, entry.getKey(), entry.getValue()), 400, "VALIDATION_FAILED");
        }
        for (var body : List.of(Map.of("privilege", CODE), Map.of("privilege", CODE, "reason", 123),
                Map.of("privilege", CODE, "reason", REASON, "requesterId", UUID.randomUUID().toString()))) {
            expectProblem(mvc.perform(post(REQUESTS).header(AUTHORIZATION, member.authorization())
                    .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body))), 400, "VALIDATION_FAILED");
        }
        expectProblem(mvc.perform(get(REQUESTS).param("page", "-1").header(AUTHORIZATION, member.authorization())),
                400, "VALIDATION_FAILED");
        expectProblem(mvc.perform(get(REQUESTS).param("size", "101").header(AUTHORIZATION, member.authorization())),
                400, "VALIDATION_FAILED");
        // A requestable code can also be effective through the member role policy.
        jdbc.update("INSERT INTO rbac_role_privileges (role_name, privilege_code) VALUES ('END_USER', ?)", CODE);
        try {
            expectProblem(submit(member, CODE, REASON), 409, "PRIVILEGE_ALREADY_GRANTED");
        } finally {
            jdbc.update("DELETE FROM rbac_role_privileges WHERE role_name = 'END_USER' AND privilege_code = ?", CODE);
        }
        submit(member, CODE, REASON).andExpect(status().isCreated());
        expectProblem(submit(member, CODE, REASON), 409, "REQUEST_ALREADY_PENDING");
    }

    static void expectProblem(ResultActions response, int httpStatus, String code) throws Exception {
        response.andExpect(status().is(httpStatus))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value(code))
                .andExpect(jsonPath("$.errors[*].rejectedValue").doesNotExist())
                .andExpect(content().string(not(containsString(REASON))));
    }

    static void grantMemberActions(JdbcTemplate jdbc, UUID id) {
        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, baseline_revision)
                VALUES (?, 'RBAC:FEATURE_READ', 'BASELINE', 1), (?, 'RBAC:REQUEST_CREATE', 'BASELINE', 1)
                """, id, id);
    }

    private ResultActions submit(Bearer bearer, String code, String reason) throws Exception {
        return mvc.perform(post(REQUESTS).header(AUTHORIZATION, bearer.authorization())
                .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(Map.of("privilege", code, "reason", reason))));
    }

    private Bearer member(String name) {
        return account(name, "ACTIVE", "END_USER", true);
    }

    private Bearer account(String name, String status, String role, boolean baseline) {
        String email = name + "@rbac.example.test";
        UUID id = MyAccessContractTest.account(jdbc, email, status, role);
        if (baseline) grantMemberActions(jdbc, id);
        return bearer(id, email, List.of("SUPER_ADMIN"));
    }
}
