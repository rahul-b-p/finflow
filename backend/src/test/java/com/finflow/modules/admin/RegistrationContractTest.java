package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;

import java.time.OffsetDateTime;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class RegistrationContractTest extends AdminFixtures {
    private static final String OVERVIEW = "/api/v1/admin/overview";
    private static final String REGISTRATIONS = "/api/v1/admin/registrations";
    private static final String READ = "ADMIN:REGISTRATION_READ";
    private static final String DECIDE = "ADMIN:REGISTRATION_DECIDE";
    private static final String APPROVE = "RBAC:ACCOUNT_APPROVAL_APPLY";

    @Autowired private JdbcTemplate jdbc;

    @Test
    void readAndDecisionRequireTheirOwnLivePrivilegesAndApprovalRetainsTheRbacGate() throws Exception {
        var reviewer = signIn(provisionReviewer(superAdmin()));
        var applicant = registerApplicant();

        mvc.perform(get(OVERVIEW)).andExpect(status().isUnauthorized());
        revokeAdminPrivilege(DECIDE);
        overview(reviewer).andExpect(status().isOk()).andExpect(jsonPath("$.pendingRegistrations").value(1));
        String ref = text(page(reviewer, 1, null).path("items").get(0), "registrationRef");
        detail(reviewer, ref).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("PENDING_APPROVAL"));
        problem(decide(reviewer, ref, "REJECTED"), 403, "ACCESS_DENIED");

        jdbc.update("INSERT INTO rbac_role_privileges (role_name, privilege_code) VALUES ('ADMIN', ?)", DECIDE);
        revokeAdminPrivilege(APPROVE);
        problem(decide(reviewer, ref, "APPROVED"), 403, "ACCESS_DENIED");
        detail(reviewer, ref).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("PENDING_APPROVAL"));

        revokeAdminPrivilege(READ);
        problem(overview(reviewer), 403, "ACCESS_DENIED");
        problem(mvc.perform(get(REGISTRATIONS).header(AUTHORIZATION, reviewer.authorization())), 403, "ACCESS_DENIED");
        problem(detail(reviewer, ref), 403, "ACCESS_DENIED");
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, applicant.id()))
                .isEqualTo("PENDING_APPROVAL");
    }

    @Test
    void overviewCountsOnlyPendingRegistrationsAndQueuePagesOldestFirst() throws Exception {
        var reviewer = superAdmin();
        approve(reviewer, registerApplicant());
        overview(reviewer).andExpect(status().isOk()).andExpect(jsonPath("$.pendingRegistrations").value(0));
        assertThat(page(reviewer, 1, null).path("items").isEmpty()).isTrue();

        var newest = registerApplicant();
        var oldest = registerApplicant();
        var middle = registerApplicant();
        var earliest = OffsetDateTime.parse("2025-01-01T09:00:00Z");
        submittedAt(oldest, earliest);
        submittedAt(middle, earliest.plusDays(1));
        submittedAt(newest, earliest.plusDays(2));
        overview(reviewer).andExpect(status().isOk()).andExpect(jsonPath("$.pendingRegistrations").value(3));

        var first = page(reviewer, 1, null);
        var item = pendingItem(first, earliest);
        String ref = text(item, "registrationRef");
        assertThat(ref).doesNotContain(oldest.id().toString());
        var details = ok(detail(reviewer, ref));
        assertThat(text(details, "applicantName")).isEqualTo(text(item, "applicantName"));
        assertThat(OffsetDateTime.parse(text(details, "submittedAt")).toInstant()).isEqualTo(earliest.toInstant());
        assertThat(text(details, "status")).isEqualTo("PENDING_APPROVAL");
        assertThat(details.hasNonNull("decision")).isFalse();

        var second = page(reviewer, 1, text(first, "nextCursor"));
        pendingItem(second, earliest.plusDays(1));
        var last = page(reviewer, 1, text(second, "nextCursor"));
        pendingItem(last, earliest.plusDays(2));
        assertThat(last.hasNonNull("nextCursor")).isFalse();
    }

    @Test
    void cursorContinuesThroughATimestampTieAfterTheAnchorIsDecided() throws Exception {
        var reviewer = superAdmin();
        var firstApplicant = registerApplicant();
        var secondApplicant = registerApplicant();
        var newest = registerApplicant();
        var earliest = OffsetDateTime.parse("2025-01-01T09:00:00Z");
        submittedAt(firstApplicant, earliest);
        submittedAt(secondApplicant, earliest);
        submittedAt(newest, earliest.plusDays(1));

        var first = page(reviewer, 1, null);
        ok(decide(reviewer, text(pendingItem(first, earliest), "registrationRef"), "REJECTED"));
        var second = page(reviewer, 1, text(first, "nextCursor"));
        pendingItem(second, earliest);
        var last = page(reviewer, 1, text(second, "nextCursor"));
        pendingItem(last, earliest.plusDays(1));
        assertThat(last.hasNonNull("nextCursor")).isFalse();
    }

    @Test
    void detailDoesNotExposeAnApplicantWithoutPendingStatusOrExactDecisionEvidence() throws Exception {
        var reviewer = superAdmin();
        var applicant = registerApplicant();
        String ref = text(page(reviewer, 1, null).path("items").get(0), "registrationRef");
        approve(reviewer, applicant); // Legacy approval does not manufacture a registration decision.
        problem(detail(reviewer, ref), 404, "RESOURCE_NOT_FOUND");
    }

    @Test
    void invalidInputsAndForeignSessionReferencesDoNotDiscloseOrDecideTheApplicant() throws Exception {
        var owner = superAdmin();
        var other = superAdmin();
        assertThat(owner.id()).isNotEqualTo(other.id());
        registerApplicant();
        registerApplicant();

        var first = page(owner, 1, null);
        String ref = text(first.path("items").get(0), "registrationRef");
        String cursor = text(first, "nextCursor");
        problem(mvc.perform(get(REGISTRATIONS).header(AUTHORIZATION, owner.authorization()).param("size", "0")),
                400, "VALIDATION_FAILED");
        problem(decide(owner, ref, "SUSPENDED"), 400, "VALIDATION_FAILED");
        String invalid = "not-a-protected-registration-reference";
        problem(detail(owner, invalid), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(invalid))));
        problem(detail(owner, cursor), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(cursor))));
        problem(detail(other, ref), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(ref))));
        problem(list(other, 1, cursor), 449, "ID_DECRYPTION_FAILED");

        // A valid reference in the second session resets its decode failure streak.
        String otherRef = text(page(other, 1, null).path("items").get(0), "registrationRef");
        detail(other, otherRef).andExpect(status().isOk());
        problem(decide(other, ref, "REJECTED"), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(ref))));
        overview(owner).andExpect(status().isOk()).andExpect(jsonPath("$.pendingRegistrations").value(2));
    }

    @Test
    void oppositeReplayReturnsTheRecordedDecisionAndCurrentAccountStatus() throws Exception {
        var reviewer = superAdmin();
        var applicant = registerApplicant();
        String ref = text(page(reviewer, 1, null).path("items").get(0), "registrationRef");
        var approved = ok(decide(reviewer, ref, "APPROVED"));
        assertThat(text(approved, "status")).isEqualTo("ACTIVE");
        var decision = approved.path("decision");
        assertThat(text(decision, "outcome")).isEqualTo("APPROVED");
        OffsetDateTime.parse(text(decision, "decidedAt"));
        var reviewerId = sessions.getReferenceSession(reviewer.id()).orElseThrow().getUserId();
        assertThat(text(decision, "reviewerRef")).doesNotContain(reviewerId.toString());
        overview(reviewer).andExpect(status().isOk()).andExpect(jsonPath("$.pendingRegistrations").value(0));
        assertThat(page(reviewer, 1, null).path("items").isEmpty()).isTrue();

        // Model a later lifecycle transition without depending on another Admin endpoint.
        assertThat(jdbc.update("UPDATE users SET status = 'SUSPENDED' WHERE id = ?", applicant.id())).isEqualTo(1);
        for (var response : List.of(ok(decide(reviewer, ref, "REJECTED")), ok(detail(reviewer, ref)))) {
            assertThat(text(response, "registrationRef")).doesNotContain(applicant.id().toString());
            assertThat(text(response, "applicantName")).isEqualTo(text(approved, "applicantName"));
            assertThat(text(response, "submittedAt")).isEqualTo(text(approved, "submittedAt"));
            assertThat(text(response, "status")).isEqualTo("SUSPENDED");
            assertThat(text(response.path("decision"), "outcome")).isEqualTo("APPROVED");
            assertThat(text(response.path("decision"), "decidedAt")).isEqualTo(text(decision, "decidedAt"));
            assertThat(text(response.path("decision"), "reviewerRef")).isEqualTo(text(decision, "reviewerRef"));
        }

        assertThat(jdbc.update("UPDATE users SET status = 'DELETED' WHERE id = ?", applicant.id())).isEqualTo(1);
        problem(detail(reviewer, ref), 404, "RESOURCE_NOT_FOUND");
        var deletedReplay = ok(decide(reviewer, ref, "REJECTED"));
        assertThat(text(deletedReplay, "status")).isEqualTo("DELETED");
        assertThat(deletedReplay.path("applicantName").asText()).isEmpty();
        assertThat(deletedReplay.path("decision")).isEqualTo(decision);
    }

    private void revokeAdminPrivilege(String code) {
        assertThat(jdbc.update("DELETE FROM rbac_role_privileges WHERE role_name = 'ADMIN' AND privilege_code = ?", code))
                .isEqualTo(1);
    }

    private void submittedAt(Account account, OffsetDateTime time) {
        assertThat(jdbc.update("UPDATE users SET created_at = ? WHERE id = ?", time, account.id())).isEqualTo(1);
    }

    private JsonNode pendingItem(JsonNode page, OffsetDateTime time) {
        var items = page.path("items");
        assertThat(items.isArray()).isTrue();
        assertThat(items.size()).isEqualTo(1);
        var item = items.get(0);
        assertThat(OffsetDateTime.parse(text(item, "submittedAt")).toInstant()).isEqualTo(time.toInstant());
        assertThat(text(item, "status")).isEqualTo("PENDING_APPROVAL");
        return item;
    }

    private ResultActions overview(Session session) throws Exception {
        return mvc.perform(get(OVERVIEW).header(AUTHORIZATION, session.authorization()));
    }

    private ResultActions detail(Session session, String ref) throws Exception {
        return mvc.perform(get(REGISTRATIONS + "/{ref}", ref).header(AUTHORIZATION, session.authorization()));
    }

    private ResultActions decide(Session session, String ref, String outcome) throws Exception {
        return mvc.perform(put(REGISTRATIONS + "/{ref}/decision", ref).header(AUTHORIZATION, session.authorization())
                .contentType(APPLICATION_JSON).content(json.createObjectNode().put("outcome", outcome).toString()));
    }

    private ResultActions list(Session session, int size, String cursor) throws Exception {
        var request = get(REGISTRATIONS).header(AUTHORIZATION, session.authorization()).param("size", String.valueOf(size));
        if (cursor != null) request.param("cursor", cursor);
        return mvc.perform(request);
    }

    private JsonNode page(Session session, int size, String cursor) throws Exception {
        return ok(list(session, size, cursor));
    }

    private JsonNode ok(ResultActions result) throws Exception {
        return json.readTree(result.andExpect(status().isOk()).andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON))
                .andExpect(header().string(CACHE_CONTROL, "no-store"))
                .andReturn().getResponse().getContentAsString(UTF_8));
    }

    private ResultActions problem(ResultActions result, int httpStatus, String code) throws Exception {
        return result.andExpect(status().is(httpStatus)).andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(httpStatus)).andExpect(jsonPath("$.errorCode").value(code));
    }

    private static String text(JsonNode object, String field) {
        var value = object.path(field);
        assertThat(value.isTextual()).as(field).isTrue();
        assertThat(value.asText()).as(field).isNotBlank();
        return value.asText();
    }
}
