package com.finflow.modules.rbac;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.crypto.AesGcmCryptoConverter;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.rbac.persistence.PrivilegeRequestRepository;
import com.finflow.modules.rbac.persistence.PrivilegeRequestRepository.Status;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.finflow.modules.rbac.MemberRequestContractTest.*;
import static org.assertj.core.api.Assertions.*;
import static org.hamcrest.Matchers.contains;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
class MemberRequestIntegrationTest extends RbacTestSupport {
    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private ObjectMapper json;
    @Autowired private PrivilegeRequestRepository requests;
    @Autowired private RbacIdentityPort identities;
    @Autowired private PlatformTransactionManager transactions;

    @BeforeEach
    void registerCapability() {
        registerRequestableCapability();
    }

    @Test
    void concurrentSubmissionsCommitOneEncryptedPendingRequestAndNoAccess() throws Exception {
        UUID member = member("race");
        var token = bearer(member, "race@rbac.example.test", List.of("END_USER"));
        var barrier = new CyclicBarrier(2);
        var pool = Executors.newFixedThreadPool(2);
        try {
            var calls = List.of(pool.submit(() -> concurrentSubmit(token, barrier)),
                    pool.submit(() -> concurrentSubmit(token, barrier)));
            var responses = List.of(calls.get(0).get(20, TimeUnit.SECONDS), calls.get(1).get(20, TimeUnit.SECONDS));
            assertThat(responses).extracting(response -> response.getStatus()).containsExactlyInAnyOrder(201, 409);
            for (var response : responses) {
                assertThat(response.getContentAsString()).doesNotContain(REASON);
                if (response.getStatus() == 409) {
                    assertThat(json.readTree(response.getContentAsString()).get("errorCode").asText())
                            .isEqualTo("REQUEST_ALREADY_PENDING");
                }
            }
        } finally {
            pool.shutdownNow();
        }
        UUID id = jdbc.queryForObject("SELECT id FROM rbac_requests WHERE requester_id = ? AND status = 'REQUESTED'",
                UUID.class, member);
        String stored = jdbc.queryForObject("SELECT reason FROM rbac_requests WHERE id = ?", String.class, id);
        assertThat(stored).doesNotContain(REASON);
        assertThat(new AesGcmCryptoConverter().convertToEntityAttribute(stored)).isEqualTo(REASON);
        var audit = jdbc.queryForList("SELECT * FROM rbac_requests_aud WHERE entity_id = ?", id.toString());
        assertThat(audit).hasSize(1);
        assertThat(audit.toString()).contains("REQUESTED", CODE).doesNotContain(REASON, stored, member.toString());
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, token.authorization())).andExpect(status().isForbidden());

        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO rbac_requests (requester_id, privilege_code, reason) VALUES (?, ?, ?)
                """, member, CODE, stored)).isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.update("UPDATE rbac_requests SET status = 'APPROVED' WHERE id = ?", id))
                .isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.update("UPDATE rbac_requests SET decided_at = CURRENT_TIMESTAMP WHERE id = ?", id))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void rejectedHistoryPersistsWhenMemberRetries() throws Exception {
        UUID member = member("retry");
        var token = bearer(member, "retry@rbac.example.test", List.of("END_USER"));
        UUID reviewer = MyAccessContractTest.account(jdbc, "reviewer@rbac.example.test", "ACTIVE", "ADMIN");
        submit(token, REASON).andExpect(status().isCreated());
        UUID rejectedId = jdbc.queryForObject("SELECT id FROM rbac_requests WHERE requester_id = ?", UUID.class, member);
        jdbc.update("""
                UPDATE rbac_requests SET status = 'REJECTED', reviewer_id = ?, decided_at = CURRENT_TIMESTAMP WHERE id = ?
                """, reviewer, rejectedId);
        mvc.perform(get(FEATURES).header(AUTHORIZATION, token.authorization())).andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.privilege == '" + CODE + "')].accessStatus", contains("REJECTED")))
                .andExpect(jsonPath("$[?(@.privilege == '" + CODE + "')].canRequest", contains(true)));
        submit(token, REASON + " retry").andExpect(status().isCreated());
        assertThat(jdbc.queryForObject("SELECT status FROM rbac_requests WHERE id = ?", String.class, rejectedId))
                .isEqualTo("REJECTED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM rbac_requests WHERE requester_id = ?", Integer.class, member))
                .isEqualTo(2);
    }

    @Test
    void reviewRepositorySeparatesReasonAndUpdatesOnlyPendingRows() throws Exception {
        UUID member = member("repository");
        UUID reviewer = MyAccessContractTest.account(jdbc, "repository-reviewer@rbac.example.test", "ACTIVE", "ADMIN");
        var token = bearer(member, "repository@rbac.example.test", List.of("END_USER"));
        submit(token, REASON).andExpect(status().isCreated());
        UUID id = jdbc.queryForObject("SELECT id FROM rbac_requests WHERE requester_id = ?", UUID.class, member);
        assertThat(requests.findById(id)).hasValueSatisfying(request -> assertThat(request.status()).isEqualTo(Status.REQUESTED));
        assertThat(requests.listPendingExcluding(reviewer, 0, 100).items()).anyMatch(request -> request.id().equals(id));
        assertThat(requests.listPendingExcluding(member, 0, 100).items()).noneMatch(request -> request.id().equals(id));
        assertThat(requests.readReasonForReview(id)).contains(REASON);
        new TransactionTemplate(transactions).executeWithoutResult(transaction -> {
            identities.lockAccounts(List.of(member, reviewer));
            assertThat(requests.lockById(id)).hasValueSatisfying(request -> assertThat(request.requesterId()).isEqualTo(member));
            assertThat(requests.decidePending(id, reviewer, Status.REJECTED)).hasValueSatisfying(request -> {
                assertThat(request.status()).isEqualTo(Status.REJECTED);
                assertThat(request.reviewerId()).isEqualTo(reviewer);
                assertThat(request.decidedAt()).isNotNull();
            });
            assertThat(requests.decidePending(id, reviewer, Status.APPROVED)).isEmpty();
        });
        assertThat(requests.listPendingExcluding(reviewer, 0, 100).items()).noneMatch(request -> request.id().equals(id));
    }

    @Test
    void auditFailureRollsBackRequest() throws Exception {
        UUID member = member("audit-failure");
        var token = bearer(member, "audit-failure@rbac.example.test", List.of("END_USER"));
        jdbc.execute("ALTER TABLE rbac_requests_aud ADD CONSTRAINT reject_new_revisions CHECK (false) NOT VALID");
        try {
            expectProblem(submit(token, REASON), 503, "RBAC_UNAVAILABLE");
            assertThat(jdbc.queryForObject("SELECT count(*) FROM rbac_requests WHERE requester_id = ?", Integer.class, member))
                    .isZero();
        } finally {
            jdbc.execute("ALTER TABLE rbac_requests_aud DROP CONSTRAINT reject_new_revisions");
        }
    }

    private UUID member(String name) {
        UUID member = MyAccessContractTest.account(jdbc, name + "@rbac.example.test", "ACTIVE", "END_USER");
        grantMemberActions(jdbc, member);
        return member;
    }

    private org.springframework.mock.web.MockHttpServletResponse concurrentSubmit(Bearer token, CyclicBarrier barrier) throws Exception {
        barrier.await(10, TimeUnit.SECONDS);
        return submit(token, "  " + REASON + "  ").andReturn().getResponse();
    }

    private ResultActions submit(Bearer token, String reason) throws Exception {
        return mvc.perform(post(REQUESTS).header(AUTHORIZATION, token.authorization()).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("privilege", CODE, "reason", reason))));
    }
}
