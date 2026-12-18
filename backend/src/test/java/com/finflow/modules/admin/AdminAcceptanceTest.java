package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.finflow.core.crypto.TotpUtils;
import com.finflow.modules.auth.controller.MfaController;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.annotation.AnnotationUtils;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.net.URI;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AdminAcceptanceTest extends AdminFixtures {
    private static final String SELF_ACCESS = "/api/v1/rbac/me/access";
    private static final String BASE = "/api/v1/admin";

    @Autowired private RbacAccessRepository access;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private TotpUtils totp;
    @Autowired @Qualifier("requestMappingHandlerMapping") private RequestMappingHandlerMapping handlerMapping;

    @Test
    void aRegisteredApplicantNeedsApprovalBeforeReceivingAnAdmittedSession() throws Exception {
        var applicant = registerApplicant();
        assertThat(access.listMemberGrants(applicant.id())).isEmpty();
        login(applicant).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("ACCOUNT_PENDING_APPROVAL"))
                .andExpect(jsonPath("$.accessToken").doesNotExist())
                .andExpect(jsonPath("$.refreshToken").doesNotExist());

        var operator = superAdmin();
        var reviewer = signIn(provisionReviewer(operator));
        approve(reviewer, applicant);
        assertThat(access.listMemberGrants(applicant.id()))
                .extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrderElementsOf(access.readBaseline().privileges());

        var member = signIn(applicant);
        assertThat(sessions.getReferenceSession(member.id())).hasValueSatisfying(session -> {
            assertThat(session.getUserId()).isEqualTo(applicant.id());
            assertThat(session.getRoles()).containsExactly("END_USER");
        });
        mvc.perform(get(SELF_ACCESS).header(AUTHORIZATION, member.authorization())).andExpect(status().isOk());
    }

    @Test
    void repeatedSignInIssuesIndependentSessionsAndLogoutRevokesBoth() throws Exception {
        var applicant = registerApplicant();
        approve(superAdmin(), applicant);
        var first = signIn(applicant);
        var second = signIn(applicant);
        assertThat(first.id()).isNotBlank().isNotEqualTo(second.id());
        assertThat(sessions.getReferenceSession(first.id())).isPresent();
        assertThat(sessions.getReferenceSession(second.id())).isPresent();
        mvc.perform(get(SELF_ACCESS).header(AUTHORIZATION, second.authorization())).andExpect(status().isOk());

        mvc.perform(post(AUTH + "/logout").header(AUTHORIZATION, first.authorization())).andExpect(status().isOk());
        assertThat(sessions.getReferenceSession(first.id())).isEmpty();
        assertThat(sessions.getReferenceSession(second.id())).isEmpty();
        mvc.perform(get(SELF_ACCESS).header(AUTHORIZATION, second.authorization())).andExpect(status().isUnauthorized());
    }

    @Test
    void everyAdminAndMfaControllerHandlerDeclaresPreAuthorize() {
        var inspected = handlerMapping.getHandlerMethods().values().stream()
                .filter(hm -> hm.getBeanType().getPackageName().startsWith("com.finflow.modules.admin")
                        || hm.getBeanType().equals(MfaController.class))
                .toList();
        assertThat(inspected).isNotEmpty();
        for (var method : inspected) {
            boolean hasPreAuthorize = AnnotationUtils.findAnnotation(method.getMethod(), PreAuthorize.class) != null
                    || AnnotationUtils.findAnnotation(method.getBeanType(), PreAuthorize.class) != null;
            assertThat(hasPreAuthorize)
                    .as("Expected @PreAuthorize on %s#%s", method.getBeanType().getSimpleName(), method.getMethod().getName())
                    .isTrue();
        }
    }

    @Test
    void endToEndModule4JourneyCoversRegistrationsDirectoryLifecycleAuditAndRequiredMfaPolicy() throws Exception {
        var superAdmin = superAdmin();
        var applicant = registerApplicant("Acceptance", "Journey");

        // US1: Overview KPI + registration inspection + approval
        ok(mvc.perform(get(BASE + "/overview").header(AUTHORIZATION, superAdmin.authorization())))
                .path("pendingRegistrations").asInt();
        String regRef = pendingRegistrationRef(superAdmin, "Acceptance", "Journey");
        JsonNode detail = ok(mvc.perform(get(BASE + "/registrations/{ref}", regRef)
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(detail.path("status").asText()).isEqualTo("PENDING_APPROVAL");

        JsonNode decision = ok(mvc.perform(put(BASE + "/registrations/{ref}/decision", regRef)
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content("{\"outcome\":\"APPROVED\",\"note\":\"Accepted in release test\"}"))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store"))));
        assertThat(decision.path("status").asText()).isEqualTo("ACTIVE");

        // US2: Directory search + detail + suspend + reinstate + member can sign in once reinstated
        String accountRef = searchAccountRef(superAdmin, applicant.email());
        JsonNode beforeSuspend = ok(mvc.perform(get(BASE + "/accounts/{ref}", accountRef)
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(beforeSuspend.path("status").asText()).isEqualTo("ACTIVE");

        JsonNode suspended = ok(mvc.perform(post(BASE + "/accounts/{ref}/suspend", accountRef)
                .header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of(
                        "expectedRevision", beforeSuspend.path("revision").asText(),
                        "note", "Temporary hold")))));
        assertThat(suspended.path("status").asText()).isEqualTo("SUSPENDED");

        JsonNode reinstated = ok(mvc.perform(post(BASE + "/accounts/{ref}/reinstate", accountRef)
                .header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of(
                        "expectedRevision", suspended.path("revision").asText(),
                        "note", "Cleared hold")))));
        assertThat(reinstated.path("status").asText()).isEqualTo("ACTIVE");

        // US4: Audit sources + revisions + protected detail inspection
        JsonNode sources = ok(mvc.perform(get(BASE + "/audit/sources").header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(sources.isArray()).isTrue();
        assertThat(sources.size()).isGreaterThanOrEqualTo(4);

        JsonNode revisions = ok(mvc.perform(get(BASE + "/audit/revisions")
                .param("size", "20")
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(revisions.path("items").isEmpty()).isFalse();
        String revRef = revisions.path("items").get(0).path("revisionRef").asText();
        String revDetail = mvc.perform(get(BASE + "/audit/revisions/{ref}", revRef)
                        .header(AUTHORIZATION, superAdmin.authorization()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(revDetail).doesNotContain(applicant.id().toString(), "admin_registration_decisions", "admin_lifecycle_actions");

        // US5: Tighten authentication policy -> enrollment continuation -> full bounded session
        JsonNode policy = ok(mvc.perform(get(BASE + "/configuration/authentication")
                .header(AUTHORIZATION, superAdmin.authorization())));
        String currentRev = policy.path("revision").asText();
        JsonNode updatedPolicy = ok(mvc.perform(put(BASE + "/configuration/authentication")
                .header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of(
                        "expectedRevision", currentRev,
                        "sessionLifetimeMinutes", 30,
                        "twoFactorMode", "REQUIRED")))));
        assertThat(updatedPolicy.path("twoFactorMode").asText()).isEqualTo("REQUIRED");

        // Unverified existing admin session is invalidated immediately after tightening to REQUIRED
        mvc.perform(get(BASE + "/configuration/authentication").header(AUTHORIZATION, superAdmin.authorization()))
                .andExpect(status().isUnauthorized());

        JsonNode enrollmentLogin = ok(login(applicant));
        assertThat(enrollmentLogin.path("status").asText()).isEqualTo("MFA_ENROLLMENT_REQUIRED");
        String enrollmentToken = enrollmentLogin.path("enrollmentToken").asText();
        assertThat(enrollmentToken).isNotBlank();

        // Restricted enrollment token cannot be used as bearer auth on RBAC or Admin endpoints
        mvc.perform(get(SELF_ACCESS).header(AUTHORIZATION, "Bearer " + enrollmentToken))
                .andExpect(status().isUnauthorized());
        mvc.perform(get(BASE + "/overview").header(AUTHORIZATION, "Bearer " + enrollmentToken))
                .andExpect(status().isUnauthorized());

        JsonNode setup = ok(mvc.perform(post(AUTH + "/mfa/enrollment/setup")
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("enrollmentToken", enrollmentToken)))));
        String secret = extractSecret(setup.path("otpauthUri").asText());
        String otp = totp.generateCode(secret, System.currentTimeMillis() / 1000L);

        JsonNode confirmed = ok(mvc.perform(post(AUTH + "/mfa/enrollment/confirm")
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of(
                        "enrollmentToken", enrollmentToken,
                        "code", otp)))));
        assertThat(confirmed.path("status").asText()).isEqualTo("AUTHENTICATED");
        String enrolledAccess = confirmed.path("accessToken").asText();
        mvc.perform(get(SELF_ACCESS).header(AUTHORIZATION, "Bearer " + enrolledAccess))
                .andExpect(status().isOk());
    }

    @Test
    void allCommittedModule4WritesRollBackAtomicallyOnAuditSinkFailure() throws Exception {
        var superAdmin = superAdmin();
        var pending = registerApplicant("Pending", "Rollback");
        String regRef = pendingRegistrationRef(superAdmin, "Pending", "Rollback");
        Integer initialDecisions = jdbc.queryForObject("SELECT COUNT(*) FROM admin_registration_decisions", Integer.class);

        withFailingAuditTrigger("admin_registration_decisions_aud", () ->
                unavailable(mvc.perform(put(BASE + "/registrations/{ref}/decision", regRef)
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content("{\"outcome\":\"APPROVED\"}"))));
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, pending.id()))
                .isEqualTo("PENDING_APPROVAL");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM admin_registration_decisions", Integer.class))
                .isEqualTo(initialDecisions);
        assertThat(access.listMemberGrants(pending.id())).isEmpty();

        var active = registerApplicant("Lifecycle", "Rollback");
        approve(superAdmin, active);
        String accountRef = searchAccountRef(superAdmin, active.email());
        String rev1 = ok(mvc.perform(get(BASE + "/accounts/{ref}", accountRef)
                .header(AUTHORIZATION, superAdmin.authorization()))).path("revision").asText();
        Integer initialLifecycle = jdbc.queryForObject("SELECT COUNT(*) FROM admin_lifecycle_actions", Integer.class);

        withFailingAuditTrigger("admin_lifecycle_actions_aud", () ->
                unavailable(mvc.perform(post(BASE + "/accounts/{ref}/suspend", accountRef)
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("expectedRevision", rev1))))));
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, active.id()))
                .isEqualTo("ACTIVE");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM admin_lifecycle_actions", Integer.class))
                .isEqualTo(initialLifecycle);

        // Suspend cleanly, then confirm reinstate and deletion also roll back atomically on audit sink failure
        String rev2 = ok(mvc.perform(post(BASE + "/accounts/{ref}/suspend", accountRef)
                .header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("expectedRevision", rev1))))).path("revision").asText();
        Integer afterSuspendCount = jdbc.queryForObject("SELECT COUNT(*) FROM admin_lifecycle_actions", Integer.class);

        withFailingAuditTrigger("admin_lifecycle_actions_aud", () ->
                unavailable(mvc.perform(post(BASE + "/accounts/{ref}/reinstate", accountRef)
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("expectedRevision", rev2))))));
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, active.id()))
                .isEqualTo("SUSPENDED");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM admin_lifecycle_actions", Integer.class))
                .isEqualTo(afterSuspendCount);

        withFailingAuditTrigger("admin_lifecycle_actions_aud", () ->
                unavailable(mvc.perform(post(BASE + "/accounts/{ref}/deletion", accountRef)
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("expectedRevision", rev2, "confirmed", true))))));
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, active.id()))
                .isEqualTo("SUSPENDED");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM admin_lifecycle_actions", Integer.class))
                .isEqualTo(afterSuspendCount);

        JsonNode initialPolicy = ok(mvc.perform(get(BASE + "/configuration/authentication")
                .header(AUTHORIZATION, superAdmin.authorization())));
        withFailingAuditTrigger("admin_authentication_policy_aud", () ->
                unavailable(mvc.perform(put(BASE + "/configuration/authentication")
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of(
                                "expectedRevision", initialPolicy.path("revision").asText(),
                                "sessionLifetimeMinutes", 45,
                                "twoFactorMode", "REQUIRED"))))));
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM admin_authentication_policy", Integer.class))
                .isZero();
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private void withFailingAuditTrigger(String shadowTable, ThrowingRunnable action) throws Exception {
        String fn = "fail_acceptance_" + UUID.randomUUID().toString().replace("-", "");
        jdbc.execute("""
                CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'injected release acceptance audit failure';
                END;
                $$
                """.formatted(fn));
        jdbc.execute("CREATE TRIGGER %s BEFORE INSERT ON %s FOR EACH ROW EXECUTE FUNCTION %s()"
                .formatted(fn, shadowTable, fn));
        try {
            action.run();
        } finally {
            jdbc.execute("DROP TRIGGER " + fn + " ON " + shadowTable);
            jdbc.execute("DROP FUNCTION " + fn + "()");
        }
    }

    private void unavailable(ResultActions actions) throws Exception {
        actions.andExpect(status().isServiceUnavailable())
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store")))
                .andExpect(jsonPath("$.errorCode").value("ADMIN_UNAVAILABLE"));
    }

    private JsonNode ok(ResultActions actions) throws Exception {
        String body = actions.andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON))
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }

    private String pendingRegistrationRef(Session operator, String firstName, String lastName) throws Exception {
        String expectedName = firstName + " " + lastName;
        String cursor = null;
        do {
            var req = get(BASE + "/registrations").param("size", "50").header(AUTHORIZATION, operator.authorization());
            if (cursor != null) req.param("cursor", cursor);
            JsonNode page = ok(mvc.perform(req));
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
        JsonNode page = ok(mvc.perform(post(BASE + "/accounts/search")
                .header(AUTHORIZATION, operator.authorization())
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("mode", "REGISTERED_EMAIL", "term", email)))));
        return page.path("items").get(0).path("accountRef").asText();
    }

    private static String extractSecret(String otpauthUri) {
        String query = URI.create(otpauthUri).getQuery();
        for (String param : query.split("&")) {
            if (param.startsWith("secret=")) {
                return param.substring("secret=".length());
            }
        }
        throw new AssertionError("Missing secret in QR URI");
    }
}
