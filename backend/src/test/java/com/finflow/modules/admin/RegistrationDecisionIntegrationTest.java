package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;

import java.util.Set;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class RegistrationDecisionIntegrationTest extends AdminFixtures {
    private static final String REGISTRATIONS = "/api/v1/admin/registrations";

    @Autowired private JdbcTemplate jdbc;
    @Autowired private RbacAccessRepository access;

    @Test
    void approvalAppliesExactlyTheBaselineAndRejectionCreatesNoGrantsOrSession() throws Exception {
        var reviewer = signIn(provisionReviewer(superAdmin()));
        var baseline = access.readBaseline().privileges();
        assertThat(baseline).isNotEmpty();

        var approved = registerApplicant();
        var approval = ok(decide(reviewer, onlyPendingRef(reviewer), "APPROVED"));
        assertOutcome(approval, "APPROVED", "ACTIVE");
        assertAccount(approved, "ACTIVE", baseline);

        var rejected = registerApplicant();
        var rejection = ok(decide(reviewer, onlyPendingRef(reviewer), "REJECTED"));
        assertOutcome(rejection, "REJECTED", "REJECTED");
        assertAccount(rejected, "REJECTED", Set.of());
        login(rejected).andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("ACCOUNT_REJECTED"))
                .andExpect(jsonPath("$.accessToken").doesNotExist()).andExpect(jsonPath("$.refreshToken").doesNotExist());

        assertThat(evidence(approved)).isEqualTo(new Evidence(2, 2, 1, baseline.size()));
        assertThat(evidence(rejected)).isEqualTo(new Evidence(2, 2, 1, 0));

        // Sign-in writes its own last-login audit revision, separate from the decision evidence above.
        var admitted = signIn(approved);
        assertThat(sessions.getReferenceSession(admitted.id())).hasValueSatisfying(session -> {
            assertThat(session.getUserId()).isEqualTo(approved.id());
            assertThat(session.getRoles()).containsExactly("END_USER");
        });
    }

    @Test
    void concurrentOppositeChoicesAndLaterReplayObserveOneCommittedDecision() throws Exception {
        var operator = superAdmin();
        var reviewer = signIn(provisionReviewer(operator));
        var applicant = registerApplicant();
        var baseline = access.readBaseline().privileges();
        String approvalRef = onlyPendingRef(reviewer);
        String rejectionRef = onlyPendingRef(operator);

        var start = new CyclicBarrier(2);
        JsonNode approval;
        JsonNode rejection;
        var workers = Executors.newFixedThreadPool(2);
        try {
            var approve = workers.submit(() -> {
                start.await(10, TimeUnit.SECONDS);
                return ok(decide(reviewer, approvalRef, "APPROVED"));
            });
            var reject = workers.submit(() -> {
                start.await(10, TimeUnit.SECONDS);
                return ok(decide(operator, rejectionRef, "REJECTED"));
            });
            approval = approve.get(20, TimeUnit.SECONDS);
            rejection = reject.get(20, TimeUnit.SECONDS);
        } finally {
            workers.shutdownNow();
            workers.awaitTermination(10, TimeUnit.SECONDS);
        }

        String winner = approval.path("decision").path("outcome").asText();
        assertThat(winner).isIn("APPROVED", "REJECTED");
        String accountStatus = winner.equals("APPROVED") ? "ACTIVE" : "REJECTED";
        Set<String> grants = winner.equals("APPROVED") ? baseline : Set.of();
        assertOutcome(approval, winner, accountStatus);
        assertOutcome(rejection, winner, accountStatus);
        // References are session scoped; compare the persisted outcome and timestamp, not ciphertext.
        String decidedAt = approval.path("decision").path("decidedAt").asText();
        assertThat(rejection.path("decision").path("decidedAt").asText()).isEqualTo(decidedAt);
        assertAccount(applicant, accountStatus, grants);
        var committed = new Evidence(1, 1, 1, grants.size());
        assertThat(evidence(applicant)).isEqualTo(committed);

        String opposite = winner.equals("APPROVED") ? "REJECTED" : "APPROVED";
        var replay = ok(decide(operator, rejectionRef, opposite));
        assertOutcome(replay, winner, accountStatus);
        assertThat(replay.path("decision").path("decidedAt").asText()).isEqualTo(decidedAt);
        assertAccount(applicant, accountStatus, grants);
        assertThat(evidence(applicant)).isEqualTo(committed);
    }

    @Test
    void failedDecisionAuditRollsBackDecisionStatusGrantsAndOtherAuditEvidence() throws Exception {
        var reviewer = superAdmin();
        var applicant = registerApplicant();
        String ref = onlyPendingRef(reviewer);
        var before = evidence(applicant);
        assertThat(before).isEqualTo(new Evidence(0, 0, 0, 0));
        assertAccount(applicant, "PENDING_APPROVAL", Set.of());

        // Fail the real INSERT at the audit sink, without assuming when or how the service writes it.
        jdbc.execute("""
                CREATE FUNCTION fail_registration_decision_audit() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'injected decision audit failure';
                END;
                $$
                """);
        jdbc.execute("""
                CREATE TRIGGER fail_registration_decision_audit BEFORE INSERT ON admin_registration_decisions_aud
                FOR EACH ROW EXECUTE FUNCTION fail_registration_decision_audit()
                """);
        try {
            decide(reviewer, ref, "APPROVED").andExpect(status().isServiceUnavailable())
                    .andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                    .andExpect(jsonPath("$.errorCode").value("ADMIN_UNAVAILABLE"));
        } finally {
            jdbc.execute("DROP TRIGGER fail_registration_decision_audit ON admin_registration_decisions_aud");
            jdbc.execute("DROP FUNCTION fail_registration_decision_audit()");
        }

        assertAccount(applicant, "PENDING_APPROVAL", Set.of());
        assertThat(evidence(applicant)).isEqualTo(before);
        var baseline = access.readBaseline().privileges();
        // Reload through the queue, as the client would after an ambiguous write failure.
        assertOutcome(ok(decide(reviewer, onlyPendingRef(reviewer), "APPROVED")), "APPROVED", "ACTIVE");
        assertAccount(applicant, "ACTIVE", baseline);
        assertThat(evidence(applicant)).isEqualTo(new Evidence(1, 1, 1, baseline.size()));
    }

    private String onlyPendingRef(Session session) throws Exception {
        var items = ok(mvc.perform(get(REGISTRATIONS).header(AUTHORIZATION, session.authorization()))).path("items");
        assertThat(items.isArray()).isTrue();
        assertThat(items.size()).isEqualTo(1);
        String ref = items.get(0).path("registrationRef").asText();
        assertThat(ref).isNotBlank();
        return ref;
    }

    private ResultActions decide(Session session, String ref, String outcome) throws Exception {
        return mvc.perform(put(REGISTRATIONS + "/{ref}/decision", ref).header(AUTHORIZATION, session.authorization())
                .contentType(APPLICATION_JSON).content(json.createObjectNode().put("outcome", outcome).toString()));
    }

    private JsonNode ok(ResultActions result) throws Exception {
        return json.readTree(result.andExpect(status().isOk()).andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON))
                .andReturn().getResponse().getContentAsString(UTF_8));
    }

    private static void assertOutcome(JsonNode response, String outcome, String accountStatus) {
        assertThat(response.path("status").asText()).isEqualTo(accountStatus);
        var decision = response.path("decision");
        assertThat(decision.path("outcome").asText()).isEqualTo(outcome);
        assertThat(decision.path("decidedAt").asText()).isNotBlank();
        assertThat(decision.path("reviewerRef").asText()).isNotBlank();
    }

    private void assertAccount(Account account, String accountStatus, Set<String> grants) {
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, account.id()))
                .isEqualTo(accountStatus);
        assertThat(access.listMemberGrants(account.id())).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrderElementsOf(grants);
    }

    private Evidence evidence(Account account) {
        // The fixture isolates Admin decision rows per test. Existing shared shadows are scoped to the applicant.
        return new Evidence(
                jdbc.queryForObject("SELECT count(*) FROM admin_registration_decisions", Long.class),
                jdbc.queryForObject("SELECT count(*) FROM admin_registration_decisions_aud", Long.class),
                jdbc.queryForObject("SELECT count(*) FROM users_aud WHERE id = ? AND rev_type = 'UPDATE'", Long.class, account.id()),
                jdbc.queryForObject("SELECT count(*) FROM rbac_member_grants_aud WHERE entity_id LIKE ?", Long.class, account.id() + "/%"));
    }

    private record Evidence(long decisions, long decisionAudits, long accountUpdates, long grantAudits) {}
}
