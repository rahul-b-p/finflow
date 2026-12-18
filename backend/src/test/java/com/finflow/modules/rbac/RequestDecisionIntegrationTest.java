package com.finflow.modules.rbac;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.audit.AuditAttribution;
import com.finflow.core.security.IdObfuscationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.finflow.modules.rbac.MemberRequestContractTest.*;
import static com.finflow.modules.rbac.RequestReviewContractTest.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
class RequestDecisionIntegrationTest extends RbacTestSupport {
    @Autowired private AuditAttribution attribution;
    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private ObjectMapper json;
    @Autowired private IdObfuscationService ids;
    @Autowired private PlatformTransactionManager transactions;

    @BeforeEach
    void registerCapability() {
        registerRequestableCapability();
    }

    @Test
    void approvalGrantsOnlyNamedAccessWithSameTokenAndRejectionGrantsNothing() throws Exception {
        var reviewer = account("decisions-reviewer", "ADMIN");
        var approved = account("decisions-approved", "END_USER");
        var rejected = account("decisions-rejected", "END_USER");
        UUID approval = submit(approved);
        UUID rejection = submit(rejected);
        fixtureAction(approved).andExpect(status().isForbidden());
        fixtureAction(rejected).andExpect(status().isForbidden());
        decide(reviewer, approval, "APPROVE").andExpect(status().isOk()).andExpect(jsonPath("$.status").value("APPROVED"));
        decide(reviewer, rejection, "REJECT").andExpect(status().isOk()).andExpect(jsonPath("$.status").value("REJECTED"));
        fixtureAction(approved).andExpect(status().isNoContent());
        fixtureAction(rejected).andExpect(status().isForbidden());
        assertThat(jdbc.queryForList("SELECT privilege_code FROM rbac_member_grants WHERE account_id = ?", String.class, approved.id()))
                .containsExactlyInAnyOrder("RBAC:FEATURE_READ", "RBAC:REQUEST_CREATE", CODE);
        assertThat(grants(approved)).isEqualTo(1);
        assertThat(grants(rejected)).isZero();
        assertDecisionAudit(approval, reviewer, "APPROVED");
        assertDecisionAudit(rejection, reviewer, "REJECTED");
        assertThat(grantAuditCount(approved)).isEqualTo(1);
        assertThat(grantAuditCount(rejected)).isZero();
        assertThat(submit(rejected)).isNotEqualTo(rejection);
    }

    @Test
    void pendingApprovalRequiresActiveMemberAndRequestablePrivilegeButRejectionDoesNot() throws Exception {
        var reviewer = account("eligibility-reviewer", "ADMIN");
        var inactive = account("eligibility-inactive", "END_USER");
        var reassigned = account("eligibility-reassigned", "END_USER");
        var noLongerRequestable = account("eligibility-catalog", "END_USER");
        UUID inactiveRequest = submit(inactive);
        UUID reassignedRequest = submit(reassigned);
        UUID catalogRequest = submit(noLongerRequestable);
        jdbc.update("UPDATE users SET status = 'PENDING_APPROVAL' WHERE id = ?", inactive.id());
        jdbc.update("UPDATE user_roles SET role_name = 'ADMIN' WHERE user_id = ?", reassigned.id());
        rejectOnly(reviewer, inactiveRequest);
        rejectOnly(reviewer, reassignedRequest);
        setRequestable(false);
        try {
            rejectOnly(reviewer, catalogRequest);
        } finally {
            setRequestable(true);
        }
    }

    @Test
    void effectiveAccessAlreadyHeldCanBeApprovedWithoutDuplicateGrantOrGrantAudit() throws Exception {
        var reviewer = account("held-reviewer", "ADMIN");
        var member = account("held-member", "END_USER");
        UUID request = submit(member);
        jdbc.update("INSERT INTO rbac_role_privileges (role_name, privilege_code) VALUES ('END_USER', ?)", CODE);
        try {
            fixtureAction(member).andExpect(status().isNoContent());
            decide(reviewer, request, "APPROVE").andExpect(status().isOk()).andExpect(jsonPath("$.status").value("APPROVED"));
            assertDecisionAudit(request, reviewer, "APPROVED");
            assertThat(grants(member)).isZero();
            assertThat(grantAuditCount(member)).isZero();
        } finally {
            jdbc.update("DELETE FROM rbac_role_privileges WHERE role_name = 'END_USER' AND privilege_code = ?", CODE);
        }
    }

    @Test
    void competingReviewersReceiveTheSameAuthoritativeOutcome() throws Exception {
        var approver = account("race-approver", "ADMIN");
        var rejecter = account("race-rejecter", "SUPER_ADMIN");
        var member = account("race-member", "END_USER");
        UUID request = submit(member);
        var barrier = new CyclicBarrier(2);
        var pool = Executors.newFixedThreadPool(2);
        try {
            var approval = pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return decisionBody(approver, request, "APPROVE");
            });
            var rejection = pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                return decisionBody(rejecter, request, "REJECT");
            });
            var first = approval.get(20, TimeUnit.SECONDS);
            var second = rejection.get(20, TimeUnit.SECONDS);
            String outcome = first.get("status").asText();
            assertThat(outcome).isIn("APPROVED", "REJECTED");
            assertThat(second.get("status")).isEqualTo(first.get("status"));
            assertThat(second.get("decidedAt")).isEqualTo(first.get("decidedAt"));
            assertThat(first.has("reason") || second.has("reason")).isFalse();
            boolean approved = "APPROVED".equals(outcome);
            assertDecisionAudit(request, approved ? approver : rejecter, outcome);
            assertThat(grants(member)).isEqualTo(approved ? 1 : 0);
            assertThat(grantAuditCount(member)).isEqualTo(approved ? 1 : 0);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void auditFailureRollsBackEvenTheNewGrantAndReviewerMetadata() throws Exception {
        var reviewer = account("rollback-reviewer", "ADMIN");
        var member = account("rollback-member", "END_USER");
        UUID request = submit(member);
        jdbc.execute("ALTER TABLE rbac_requests_aud ADD CONSTRAINT reject_decision_audits CHECK (false) NOT VALID");
        try {
            expectProblem(decide(reviewer, request, "APPROVE"), 503, "RBAC_UNAVAILABLE");
            var row = jdbc.queryForMap("SELECT status, reviewer_id, decided_at FROM rbac_requests WHERE id = ?", request);
            assertThat(row).containsEntry("status", "REQUESTED").containsEntry("reviewer_id", null).containsEntry("decided_at", null);
            assertThat(grants(member)).isZero();
            assertThat(grantAuditCount(member)).isZero();
            fixtureAction(member).andExpect(status().isForbidden());
        } finally {
            jdbc.execute("ALTER TABLE rbac_requests_aud DROP CONSTRAINT reject_decision_audits");
        }
        decide(reviewer, request, "APPROVE").andExpect(status().isOk());
        fixtureAction(member).andExpect(status().isNoContent());
    }

    private record Account(UUID id, Bearer token) {}

    private Account account(String name, String role) {
        String email = name + "@rbac.example.test";
        UUID id = MyAccessContractTest.account(jdbc, email, "ACTIVE", role);
        if ("END_USER".equals(role)) grantMemberActions(jdbc, id);
        return new Account(id, bearer(id, email, List.of("END_USER")));
    }

    private UUID submit(Account member) throws Exception {
        var result = mvc.perform(post(REQUESTS).header(AUTHORIZATION, member.token().authorization())
                        .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(Map.of("privilege", CODE, "reason", REASON))))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        return ids.deobfuscateScoped(json.readTree(result).get("requestRef").asText(), member.token().sessionEncryptionKey(), REQUEST_PURPOSE);
    }

    private ResultActions fixtureAction(Account account) throws Exception {
        return mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, account.token().authorization()));
    }

    private String ref(Account reviewer, UUID request) {
        return ids.obfuscateScoped(request, reviewer.token().sessionEncryptionKey(), REQUEST_PURPOSE);
    }

    private ResultActions decide(Account reviewer, UUID request, String action) throws Exception {
        return mvc.perform(put(REVIEW + "/{ref}/decision", ref(reviewer, request)).header(AUTHORIZATION, reviewer.token().authorization())
                .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(Map.of("decision", action))));
    }

    private JsonNode decisionBody(Account reviewer, UUID request, String action) throws Exception {
        return json.readTree(decide(reviewer, request, action).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    private void rejectOnly(Account reviewer, UUID request) throws Exception {
        mvc.perform(get(REVIEW + "/{ref}", ref(reviewer, request)).header(AUTHORIZATION, reviewer.token().authorization()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.allowedDecisions", contains("REJECT")));
        expectProblem(decide(reviewer, request, "APPROVE"), 409, "REQUEST_NO_LONGER_ELIGIBLE");
        decide(reviewer, request, "REJECT").andExpect(status().isOk()).andExpect(jsonPath("$.status").value("REJECTED"));
        assertDecisionAudit(request, reviewer, "REJECTED");
    }

    private void assertDecisionAudit(UUID request, Account reviewer, String outcome) throws Exception {
        var revision = jdbc.queryForMap("SELECT * FROM rbac_requests_aud WHERE entity_id = ? AND rev_type = 'UPDATE'", request.toString());
        assertThat(revision.toString()).doesNotContain(REASON, reviewer.id().toString(), "127.0.0.1");
        assertThat(revision.get("modified_by")).isEqualTo(attribution.protectedActor(reviewer.id()));
        var diff = json.readTree(revision.get("diff_data").toString());
        assertThat(diff).isEqualTo(json.readTree("{\"before\":{\"status\":\"REQUESTED\"},\"after\":{\"status\":\"" + outcome + "\"}}"));
        assertThat(jdbc.queryForObject("SELECT reviewer_id FROM rbac_requests WHERE id = ?", UUID.class, request)).isEqualTo(reviewer.id());
        assertThat(jdbc.queryForObject("SELECT decided_at FROM rbac_requests WHERE id = ?", OffsetDateTime.class, request)).isNotNull();
    }

    private int grants(Account member) {
        return jdbc.queryForObject("SELECT count(*) FROM rbac_member_grants WHERE account_id = ? AND privilege_code = ?", Integer.class, member.id(), CODE);
    }

    private int grantAuditCount(Account member) {
        return jdbc.queryForObject("SELECT count(*) FROM rbac_member_grants_aud WHERE entity_id = ?", Integer.class, member.id() + "/" + CODE);
    }

    private void setRequestable(boolean requestable) {
        new TransactionTemplate(transactions).executeWithoutResult(transaction -> {
            jdbc.execute("ALTER TABLE rbac_privileges DISABLE TRIGGER rbac_catalog_migration_only");
            jdbc.update("UPDATE rbac_privileges SET requestable = ? WHERE code = ?", requestable, CODE);
            jdbc.execute("ALTER TABLE rbac_privileges ENABLE ALWAYS TRIGGER rbac_catalog_migration_only");
        });
    }
}
