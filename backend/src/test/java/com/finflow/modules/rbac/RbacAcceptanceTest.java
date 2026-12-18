package com.finflow.modules.rbac;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.audit.AuditCoverageRegistry;
import com.finflow.core.audit.AuditAttribution;
import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.foundation.repository.UserRepository;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.service.AccountApprovalService;
import com.finflow.modules.rbac.service.AccountApprovalService.Result;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.finflow.modules.rbac.MemberRequestContractTest.*;
import static com.finflow.modules.rbac.MyAccessContractTest.account;
import static com.finflow.modules.rbac.RbacPolicyContractTest.*;
import static com.finflow.modules.rbac.RequestReviewContractTest.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
class RbacAcceptanceTest extends RbacTestSupport {

    private static final String ADMIN_EMAIL = "admin@rbac.example.test";
    private static final String NEW_DEFAULT = "TEST:ACCEPTANCE_DEFAULT";
    private static final String ACCOUNT_PURPOSE = "finflow:rbac:account:v1";

    @Autowired private AuditAttribution attribution;
    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private ObjectMapper json;
    @Autowired private IdObfuscationService ids;
    @Autowired private UserRepository users;
    @Autowired private RbacAccessRepository access;
    @Autowired private AccountApprovalService approvals;
    @Autowired private AuditCoverageRegistry auditRegistry;
    @Autowired @Qualifier("requestMappingHandlerMapping") private RequestMappingHandlerMapping handlerMapping;
    @Autowired private PlatformTransactionManager transactions;

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void sc001ExercisesAllTwelveOperationsAcrossRolesDenialsAndDecodeRecovery() throws Exception {
        registerRequestableCapability();
        UUID superAdminId = users.findUserByEmail(ADMIN_EMAIL).orElseThrow().getId();
        var superAdmin = bearer(superAdminId, ADMIN_EMAIL, List.of("SUPER_ADMIN"));
        UUID reviewerId = account(jdbc, "acc-reviewer@rbac.test", "ACTIVE", "ADMIN");
        var reviewer = bearer(reviewerId, "acc-reviewer@rbac.test", List.of("SUPER_ADMIN"));
        UUID memberId = account(jdbc, "acc-member@rbac.test", "PENDING_APPROVAL", "END_USER");
        authorizeAs(superAdminId, superAdmin);
        assertThat(approvals.approvePendingEndUser(memberId)).isEqualTo(Result.ACTIVATED);
        SecurityContextHolder.clearContext();
        var member = bearer(memberId, "acc-member@rbac.test", List.of("SUPER_ADMIN"));

        UUID inactiveId = account(jdbc, "acc-inactive@rbac.test", "SUSPENDED", "END_USER");
        var inactive = bearer(inactiveId, "acc-inactive@rbac.test", List.of("END_USER"));

        // 1-4: Member endpoints & effective access across roles
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, member.authorization())).andExpect(status().isOk());
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isOk());
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, superAdmin.authorization())).andExpect(status().isOk());
        mvc.perform(get(FEATURES).header(AUTHORIZATION, member.authorization())).andExpect(status().isOk());
        mvc.perform(get(REQUESTS).header(AUTHORIZATION, member.authorization())).andExpect(status().isOk());
        String created = mvc.perform(post(REQUESTS).header(AUTHORIZATION, member.authorization())
                        .contentType(APPLICATION_JSON).content(json.writeValueAsString(Map.of("privilege", CODE, "reason", REASON))))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        UUID requestId = ids.deobfuscateScoped(json.readTree(created).get("requestRef").asText(),
                member.sessionEncryptionKey(), REQUEST_PURPOSE);

        // Denied member feature/request operations for ADMIN, SUPER_ADMIN, inactive, unauthenticated
        for (Bearer denied : List.of(reviewer, superAdmin)) {
            mvc.perform(get(FEATURES).header(AUTHORIZATION, denied.authorization())).andExpect(status().isForbidden());
            mvc.perform(get(REQUESTS).header(AUTHORIZATION, denied.authorization())).andExpect(status().isForbidden());
            mvc.perform(post(REQUESTS).header(AUTHORIZATION, denied.authorization()).contentType(APPLICATION_JSON)
                    .content(json.writeValueAsString(Map.of("privilege", CODE, "reason", REASON)))).andExpect(status().isForbidden());
        }
        mvc.perform(get("/api/v1/rbac/me/access")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, inactive.authorization())).andExpect(status().isUnauthorized());

        // 5-7: Request review endpoints
        mvc.perform(get(REVIEW).header(AUTHORIZATION, member.authorization())).andExpect(status().isForbidden());
        String queueBody = mvc.perform(get(REVIEW).header(AUTHORIZATION, reviewer.authorization()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(queueBody).doesNotContain(REASON, memberId.toString());
        String reviewerReqRef = ids.obfuscateScoped(requestId, reviewer.sessionEncryptionKey(), REQUEST_PURPOSE);
        mvc.perform(get(REVIEW + "/{ref}", reviewerReqRef).header(AUTHORIZATION, reviewer.authorization()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.reason").value(REASON));

        // 8-12: Role catalog, defaults, role-targets, role assignment
        mvc.perform(get(ROLES).header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isOk());
        mvc.perform(get(DEFAULTS).header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isForbidden());
        mvc.perform(put(DEFAULTS).header(AUTHORIZATION, reviewer.authorization()).contentType(APPLICATION_JSON)
                .content(defaults(1, MINIMUM))).andExpect(status().isForbidden());
        mvc.perform(get(TARGETS).header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isForbidden());

        long currentRev = access.readBaseline().revision();
        mvc.perform(get(ROLES).header(AUTHORIZATION, superAdmin.authorization())).andExpect(status().isOk());
        mvc.perform(get(DEFAULTS).header(AUTHORIZATION, superAdmin.authorization())).andExpect(status().isOk());
        mvc.perform(put(DEFAULTS).header(AUTHORIZATION, superAdmin.authorization()).contentType(APPLICATION_JSON)
                .content(defaults(currentRev, MINIMUM))).andExpect(status().isOk());
        mvc.perform(get(TARGETS).header(AUTHORIZATION, superAdmin.authorization())).andExpect(status().isOk());
        String targetRef = ids.obfuscateScoped(reviewerId, superAdmin.sessionEncryptionKey(), ACCOUNT_PURPOSE);
        mvc.perform(put(rolePath(targetRef)).header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON).content(role("ADMIN", "ADMIN")))
                .andExpect(status().isOk());

        // Self-assignment & self-review forbidden
        String selfRef = ids.obfuscateScoped(superAdminId, superAdmin.sessionEncryptionKey(), ACCOUNT_PURPOSE);
        mvc.perform(put(rolePath(selfRef)).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(role("SUPER_ADMIN", "ADMIN"))).andExpect(status().isForbidden());

        // Decode recovery: 2 failures (449) -> valid decode resets -> 2 more (449) -> valid out-of-scope does NOT increment -> 3rd revokes (401)
        String missingAccountRef = ids.obfuscateScoped(UUID.randomUUID(), superAdmin.sessionEncryptionKey(), ACCOUNT_PURPOSE);
        for (int i = 0; i < 2; i++) {
            mvc.perform(put(rolePath("bad-ref")).header(AUTHORIZATION, superAdmin.authorization())
                    .contentType(APPLICATION_JSON).content(role("ADMIN", "ADMIN"))).andExpect(status().is(449));
        }
        mvc.perform(put(rolePath(targetRef)).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(role("ADMIN", "ADMIN"))).andExpect(status().isOk());
        mvc.perform(put(rolePath(missingAccountRef)).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(role("ADMIN", "ADMIN"))).andExpect(status().isNotFound());
        for (int i = 0; i < 2; i++) {
            mvc.perform(put(rolePath("bad-ref")).header(AUTHORIZATION, superAdmin.authorization())
                    .contentType(APPLICATION_JSON).content(role("ADMIN", "ADMIN"))).andExpect(status().is(449));
        }
        mvc.perform(put(rolePath("bad-ref")).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(role("ADMIN", "ADMIN"))).andExpect(status().isUnauthorized());
        assertThat(sessions.getReferenceSession(superAdmin.sessionId())).isEmpty();

        // Storage unavailable fails closed with 503
        jdbc.execute("ALTER TABLE rbac_requests RENAME TO acc_unavailable_requests");
        try {
            mvc.perform(get(REVIEW).header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.errorCode").value("RBAC_UNAVAILABLE"));
        } finally {
            jdbc.execute("ALTER TABLE acc_unavailable_requests RENAME TO rbac_requests");
        }

        // Complete the pending decision to clean up queue state for subsequent assertions
        mvc.perform(put(REVIEW + "/{ref}/decision", reviewerReqRef).header(AUTHORIZATION, reviewer.authorization())
                .contentType(APPLICATION_JSON).content("{\"decision\":\"REJECT\"}")).andExpect(status().isOk());
    }

    @Test
    void sc002AndSc003AndSc005VerifyBaselineRequestsRoleTransitionsAuditPrivacyAndNoProdFixtures() throws Exception {
        registerRequestableCapability();
        addDefaultCapability();
        UUID superAdminId = users.findUserByEmail(ADMIN_EMAIL).orElseThrow().getId();
        var superAdmin = bearer(superAdminId, ADMIN_EMAIL, List.of("SUPER_ADMIN"));
        UUID reviewerId = account(jdbc, "sc-reviewer@rbac.test", "ACTIVE", "ADMIN");
        var reviewer = bearer(reviewerId, "sc-reviewer@rbac.test", List.of("ADMIN"));

        // SC-002: Approve pending member -> exact baseline; update defaults -> approve second -> first unchanged; retry -> ALREADY_ACTIVE; audit failure -> rollback
        UUID firstMember = account(jdbc, "sc-first@rbac.test", "PENDING_APPROVAL", "END_USER");
        authorizeAs(superAdminId, superAdmin);
        assertThat(approvals.approvePendingEndUser(firstMember)).isEqualTo(Result.ACTIVATED);
        SecurityContextHolder.clearContext();
        assertThat(access.listMemberGrants(firstMember)).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrder(FEATURE, REQUEST);

        long rev = access.readBaseline().revision();
        mvc.perform(put(DEFAULTS).header(AUTHORIZATION, superAdmin.authorization()).contentType(APPLICATION_JSON)
                        .content(defaults(rev, MINIMUM + ",\"" + NEW_DEFAULT + "\"")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.revision").value(rev + 1));

        UUID secondMember = account(jdbc, "sc-second@rbac.test", "PENDING_APPROVAL", "END_USER");
        authorizeAs(superAdminId, superAdmin);
        assertThat(approvals.approvePendingEndUser(secondMember)).isEqualTo(Result.ACTIVATED);
        assertThat(approvals.approvePendingEndUser(firstMember)).isEqualTo(Result.ALREADY_ACTIVE);
        SecurityContextHolder.clearContext();

        assertThat(access.listMemberGrants(firstMember)).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrder(FEATURE, REQUEST);
        assertThat(access.listMemberGrants(secondMember)).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrder(FEATURE, REQUEST, NEW_DEFAULT);

        UUID failingApproval = account(jdbc, "sc-fail@rbac.test", "PENDING_APPROVAL", "END_USER");
        jdbc.execute("ALTER TABLE rbac_member_grants_aud ADD CONSTRAINT sc_reject_grant_audit CHECK (false) NOT VALID");
        try {
            authorizeAs(superAdminId, superAdmin);
            assertThatThrownBy(() -> approvals.approvePendingEndUser(failingApproval))
                    .isInstanceOf(IllegalStateException.class);
            SecurityContextHolder.clearContext();
        } finally {
            jdbc.execute("ALTER TABLE rbac_member_grants_aud DROP CONSTRAINT sc_reject_grant_audit");
        }
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, failingApproval))
                .isEqualTo("PENDING_APPROVAL");
        assertThat(access.listMemberGrants(failingApproval)).isEmpty();

        // SC-003: Concurrent submissions -> 1 pending; race approve/reject -> 1 terminal; same-session enforcement; role round-trip resets to current baseline
        var memberToken = bearer(firstMember, "sc-first@rbac.test", List.of("END_USER"));
        var barrier = new CyclicBarrier(2);
        var pool = Executors.newFixedThreadPool(2);
        try {
            var s1 = pool.submit(() -> concurrentSubmit(memberToken, barrier));
            var s2 = pool.submit(() -> concurrentSubmit(memberToken, barrier));
            assertThat(List.of(s1.get(15, TimeUnit.SECONDS), s2.get(15, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(201, 409);
        } finally {
            pool.shutdownNow();
        }
        UUID pendingReq = jdbc.queryForObject(
                "SELECT id FROM rbac_requests WHERE requester_id = ? AND status = 'REQUESTED'",
                UUID.class, firstMember);
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, memberToken.authorization())).andExpect(status().isForbidden());

        String revReqRef = ids.obfuscateScoped(pendingReq, reviewer.sessionEncryptionKey(), REQUEST_PURPOSE);
        String adminReqRef = ids.obfuscateScoped(pendingReq, superAdmin.sessionEncryptionKey(), REQUEST_PURPOSE);
        var decPool = Executors.newFixedThreadPool(2);
        var decBarrier = new CyclicBarrier(2);
        try {
            var d1 = decPool.submit(() -> concurrentDecide(reviewer, revReqRef, "APPROVE", decBarrier));
            var d2 = decPool.submit(() -> concurrentDecide(superAdmin, adminReqRef, "REJECT", decBarrier));
            String outcome1 = json.readTree(d1.get(15, TimeUnit.SECONDS)).get("status").asText();
            String outcome2 = json.readTree(d2.get(15, TimeUnit.SECONDS)).get("status").asText();
            assertThat(outcome1).isIn("APPROVED", "REJECTED");
            assertThat(outcome2).isEqualTo(outcome1);
        } finally {
            decPool.shutdownNow();
        }

        // Ensure an approved grant for firstMember so we can verify live access + role departure/return
        String currentStatus = jdbc.queryForObject("SELECT status FROM rbac_requests WHERE id = ?", String.class, pendingReq);
        if ("REJECTED".equals(currentStatus)) {
            String retryBody = mvc.perform(post(REQUESTS).header(AUTHORIZATION, memberToken.authorization())
                            .contentType(APPLICATION_JSON).content(json.writeValueAsString(Map.of("privilege", CODE, "reason", REASON))))
                    .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
            UUID retryId = ids.deobfuscateScoped(json.readTree(retryBody).get("requestRef").asText(),
                    memberToken.sessionEncryptionKey(), REQUEST_PURPOSE);
            mvc.perform(put(REVIEW + "/{ref}/decision",
                            ids.obfuscateScoped(retryId, reviewer.sessionEncryptionKey(), REQUEST_PURPOSE))
                            .header(AUTHORIZATION, reviewer.authorization()).contentType(APPLICATION_JSON)
                            .content("{\"decision\":\"APPROVE\"}"))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("APPROVED"));
        }

        // Same token immediately authorized for FIXTURE_ACTION
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, memberToken.authorization())).andExpect(status().isNoContent());

        // Move END_USER -> ADMIN -> END_USER on same token: old request grant removed, current baseline (rev + 1) applied
        String firstMemberRef = ids.obfuscateScoped(firstMember, superAdmin.sessionEncryptionKey(), ACCOUNT_PURPOSE);
        mvc.perform(put(rolePath(firstMemberRef)).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(role("END_USER", "ADMIN"))).andExpect(status().isOk());
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, memberToken.authorization())).andExpect(status().isForbidden());
        mvc.perform(get(REVIEW).header(AUTHORIZATION, memberToken.authorization())).andExpect(status().isOk());

        mvc.perform(put(rolePath(firstMemberRef)).header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON).content(role("ADMIN", "END_USER"))).andExpect(status().isOk());
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, memberToken.authorization())).andExpect(status().isForbidden());
        assertThat(access.listMemberGrants(firstMember)).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrder(FEATURE, REQUEST, NEW_DEFAULT);

        // SC-005: Audit coverage & privacy checks
        assertThat(auditRegistry.shadowTables()).contains(
                "rbac_privileges_aud", "rbac_role_privileges_aud", "rbac_default_policy_aud",
                "rbac_default_privileges_aud", "rbac_member_grants_aud", "rbac_requests_aud", "user_roles_aud");
        for (String table : auditRegistry.shadowTables()) {
            var rows = jdbc.queryForList("SELECT modified_by, diff_data::text FROM " + table);
            for (var row : rows) {
                assertThat(row.get("modified_by").toString()).doesNotContain(superAdminId.toString(), reviewerId.toString());
                assertThat(row.get("diff_data").toString()).doesNotContain(REASON, "sc-first@rbac.test");
            }
        }
        String protectedActor = jdbc.queryForObject("""
                SELECT modified_by FROM users_aud WHERE id = ? AND rev_type = 'UPDATE'
                """, String.class, firstMember);
        assertThat(protectedActor).isEqualTo(attribution.protectedActor(superAdminId));

        // Restore baseline to minimum before verifying production catalog invariants
        mvc.perform(put(DEFAULTS).header(AUTHORIZATION, superAdmin.authorization()).contentType(APPLICATION_JSON)
                        .content(defaults(rev + 1, MINIMUM))).andExpect(status().isOk());

        // Verify all production controllers are annotated with @PreAuthorize and no test fixture route/capability exists in production sources
        handlerMapping.getHandlerMethods().forEach((info, handler) -> {
            Class<?> controller = handler.getBeanType();
            if (controller.getPackageName().startsWith("com.finflow.modules.")) {
                boolean hasPreAuthorize = AnnotatedElementUtils.hasAnnotation(handler.getMethod(), PreAuthorize.class)
                        || AnnotatedElementUtils.hasAnnotation(controller, PreAuthorize.class);
                if (!controller.getSimpleName().equals("AuthController")
                        && !controller.getSimpleName().equals("OAuth2Controller")) {
                    assertThat(hasPreAuthorize).as("controller method %s", handler).isTrue();
                }
            }
        });
        String seedChangelog = Files.readString(Path.of("src/main/resources/db/changelog/v1.1.0/v1.1.0-002-rbac-seed.xml"));
        assertThat(seedChangelog).doesNotContain("TEST:", "fixture-action");

        if (Boolean.getBoolean("rbac.browserReview")) {
            RbacBrowserReviewFixture.runFromSystemProperties();
        }
    }

    private void addDefaultCapability() {
        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            jdbc.execute("ALTER TABLE rbac_privileges DISABLE TRIGGER rbac_catalog_migration_only");
            jdbc.update("INSERT INTO rbac_privileges VALUES (?, 'Acceptance default fixture', true, false) ON CONFLICT DO NOTHING", NEW_DEFAULT);
            jdbc.execute("ALTER TABLE rbac_privileges ENABLE ALWAYS TRIGGER rbac_catalog_migration_only");
        });
    }

    private void authorizeAs(UUID actorId, Bearer token) {
        var principal = new UserPrincipal(actorId, ADMIN_EMAIL, token.sessionId(), List.of("SUPER_ADMIN"));
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
        SecurityContextHolder.setContext(context);
    }

    private int concurrentSubmit(Bearer token, CyclicBarrier barrier) throws Exception {
        barrier.await(10, TimeUnit.SECONDS);
        return mvc.perform(post(REQUESTS).header(AUTHORIZATION, token.authorization())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("privilege", CODE, "reason", REASON))))
                .andReturn().getResponse().getStatus();
    }

    private String concurrentDecide(Bearer actor, String ref, String decision, CyclicBarrier barrier) throws Exception {
        barrier.await(10, TimeUnit.SECONDS);
        return mvc.perform(put(REVIEW + "/{ref}/decision", ref).header(AUTHORIZATION, actor.authorization())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("decision", decision))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
    }
}
