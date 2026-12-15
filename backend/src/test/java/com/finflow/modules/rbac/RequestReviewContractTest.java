package com.finflow.modules.rbac;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.security.IdObfuscationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.finflow.modules.rbac.MemberRequestContractTest.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
class RequestReviewContractTest extends RbacTestSupport {
    static final String REVIEW = "/api/v1/rbac/requests";
    static final String REQUEST_PURPOSE = "finflow:rbac:request:v1";

    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private IdObfuscationService ids;
    @Autowired private ObjectMapper json;

    @BeforeEach
    void prepareQueue() {
        registerRequestableCapability();
        jdbc.update("DELETE FROM rbac_requests");
    }

    @Test
    void pagesOldestPendingRequestsAndOnlyScopedDetailContainsReason() throws Exception {
        var reviewer = account("queue-reviewer", "ADMIN");
        var first = account("queue-first", "END_USER");
        var second = account("queue-second", "END_USER");
        UUID firstId = submit(first);
        UUID secondId = submit(second);
        jdbc.update("UPDATE rbac_requests SET submitted_at = CURRENT_TIMESTAMP WHERE id IN (?, ?)", firstId, secondId);
        var ordered = jdbc.queryForList("SELECT id FROM rbac_requests ORDER BY submitted_at, id", UUID.class);

        for (int page = 0; page < 2; page++) {
            String body = mvc.perform(get(REVIEW).param("page", Integer.toString(page)).param("size", "1")
                            .header(AUTHORIZATION, reviewer.token().authorization()))
                    .andExpect(status().isOk()).andExpect(header().string(CACHE_CONTROL, "no-store, private"))
                    .andExpect(jsonPath("$.page").value(page)).andExpect(jsonPath("$.hasMore").value(page == 0))
                    .andExpect(jsonPath("$.items", hasSize(1))).andExpect(jsonPath("$.items[0].status").value("REQUESTED"))
                    .andExpect(jsonPath("$.items[0].reason").doesNotHaveJsonPath())
                    .andExpect(jsonPath("$.items[0].decidedAt").doesNotHaveJsonPath())
                    .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
            var item = json.readTree(body).get("items").get(0);
            String requestRef = item.get("requestRef").asText();
            assertThat(ids.deobfuscateScoped(requestRef, reviewer.token().sessionEncryptionKey(), REQUEST_PURPOSE))
                    .isEqualTo(ordered.get(page));
            assertThat(body).doesNotContain(REASON, firstId.toString(), secondId.toString(),
                    first.id().toString(), second.id().toString(), first.email(), second.email(), "Test Member");
            detail(reviewer, requestRef).andExpect(status().isOk())
                    .andExpect(header().string(CACHE_CONTROL, "no-store, private"))
                    .andExpect(jsonPath("$.requesterLabel").value(item.get("requesterLabel").asText()))
                    .andExpect(jsonPath("$.feature.privilege").value(CODE)).andExpect(jsonPath("$.reason").value(REASON))
                    .andExpect(jsonPath("$.allowedDecisions", containsInAnyOrder("APPROVE", "REJECT")))
                    .andExpect(content().string(not(containsString(first.email()))));
        }
        var ref = ref(reviewer, firstId);
        decide(reviewer, ref, "{\"decision\":\"REJECT\"}").andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REJECTED")).andExpect(jsonPath("$.decidedAt").isString())
                .andExpect(jsonPath("$.reason").doesNotHaveJsonPath()).andExpect(jsonPath("$.requesterLabel").doesNotHaveJsonPath());
        decide(reviewer, ref, "{\"decision\":\"APPROVE\"}").andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REJECTED"));
        detail(reviewer, ref).andExpect(status().isOk()).andExpect(jsonPath("$.allowedDecisions").isEmpty());
        for (String invalid : List.of("{}", "{\"decision\":\"approve\"}", "{\"decision\":0}",
                "{\"decision\":\"APPROVE\",\"reviewer\":\"other\"}")) {
            expectProblem(decide(reviewer, ref, invalid), 400, "VALIDATION_FAILED");
        }
    }

    @Test
    void distinguishesUnavailableFromEmptyAndRequiresExplicitLivePrivilege() throws Exception {
        var reviewer = account("empty-reviewer", "ADMIN");
        var denied = account("denied-reviewer", "END_USER");
        expectProblem(mvc.perform(get(REVIEW)), 401, "INVALID_CREDENTIALS");
        expectProblem(mvc.perform(get(REVIEW).header(AUTHORIZATION, denied.token().authorization())), 403, "ACCESS_DENIED");
        expectProblem(detail(denied, "invalid-ref"), 403, "ACCESS_DENIED");
        expectProblem(decide(denied, "invalid-ref", "{\"decision\":\"REJECT\"}"), 403, "ACCESS_DENIED");
        mvc.perform(get(REVIEW).header(AUTHORIZATION, reviewer.token().authorization()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items").isEmpty()).andExpect(jsonPath("$.hasMore").value(false));
        jdbc.execute("ALTER TABLE rbac_requests RENAME TO unavailable_requests");
        try {
            expectProblem(mvc.perform(get(REVIEW).header(AUTHORIZATION, reviewer.token().authorization())), 503, "RBAC_UNAVAILABLE");
        } finally {
            jdbc.execute("ALTER TABLE unavailable_requests RENAME TO rbac_requests");
        }
    }

    @Test
    void validMissingAndSelfReferencesAreNotDecodeFailuresAndFailuresRevokeOnlyAfterThree() throws Exception {
        var member = account("self-reviewer", "END_USER");
        UUID own = submit(member);
        jdbc.update("UPDATE user_roles SET role_name = 'ADMIN' WHERE user_id = ?", member.id());
        String ownRef = ref(member, own);
        String missingRef = ref(member, UUID.randomUUID());
        String wrongPurpose = ids.obfuscateScoped(own, member.token().sessionEncryptionKey(), "finflow:rbac:account:v1");
        mvc.perform(get(REVIEW).header(AUTHORIZATION, member.token().authorization()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items").isEmpty());
        expectProblem(detail(member, wrongPurpose), 449, "ID_DECRYPTION_FAILED");
        expectProblem(detail(member, "invalid-ref"), 449, "ID_DECRYPTION_FAILED");
        expectProblem(detail(member, missingRef).andExpect(content().string(not(containsString(missingRef)))),
                404, "RESOURCE_NOT_FOUND");
        expectProblem(detail(member, "invalid-ref"), 449, "ID_DECRYPTION_FAILED");
        expectProblem(decide(member, "invalid-ref", "{\"decision\":\"REJECT\"}"), 449, "ID_DECRYPTION_FAILED");
        expectProblem(detail(member, ownRef), 403, "ACCESS_DENIED");
        expectProblem(decide(member, ownRef, "{\"decision\":\"REJECT\"}"), 403, "ACCESS_DENIED");
        expectProblem(detail(member, "invalid-ref"), 449, "ID_DECRYPTION_FAILED");
        expectProblem(detail(member, "invalid-ref"), 449, "ID_DECRYPTION_FAILED");
        expectProblem(detail(member, "invalid-ref"), 401, "INVALID_CREDENTIALS");
        assertThat(sessions.getReferenceSession(member.token().sessionId())).isEmpty();
        expectProblem(detail(member, ownRef), 401, "INVALID_CREDENTIALS");
    }

    private record Account(UUID id, String email, Bearer token) {}

    private Account account(String name, String role) {
        String email = name + "@rbac.example.test";
        UUID id = MyAccessContractTest.account(jdbc, email, "ACTIVE", role);
        if ("END_USER".equals(role)) grantMemberActions(jdbc, id);
        return new Account(id, email, bearer(id, email, List.of("SUPER_ADMIN")));
    }

    private UUID submit(Account member) throws Exception {
        mvc.perform(post(REQUESTS).header(AUTHORIZATION, member.token().authorization())
                .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(Map.of("privilege", CODE, "reason", REASON))))
                .andExpect(status().isCreated());
        return jdbc.queryForObject("SELECT id FROM rbac_requests WHERE requester_id = ?", UUID.class, member.id());
    }

    private String ref(Account reviewer, UUID request) {
        return ids.obfuscateScoped(request, reviewer.token().sessionEncryptionKey(), REQUEST_PURPOSE);
    }

    private ResultActions detail(Account reviewer, String ref) throws Exception {
        return mvc.perform(get(REVIEW + "/{ref}", ref).header(AUTHORIZATION, reviewer.token().authorization()));
    }

    private ResultActions decide(Account reviewer, String ref, String body) throws Exception {
        return mvc.perform(put(REVIEW + "/{ref}/decision", ref).header(AUTHORIZATION, reviewer.token().authorization())
                .contentType(MediaType.APPLICATION_JSON).content(body));
    }
}
