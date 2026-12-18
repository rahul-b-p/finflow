package com.finflow.modules.rbac;

import com.finflow.core.audit.AuditAttribution;
import com.finflow.core.exception.RbacProblemException;
import com.finflow.core.exception.RbacProblemException.Code;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.foundation.repository.UserRepository;
import com.finflow.modules.foundation.service.RbacIdentityPort.Account;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.service.AccountApprovalService;
import com.finflow.modules.rbac.service.AccountApprovalService.RegistrationDecisionHandler;
import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestComponent;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import javax.sql.DataSource;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static com.finflow.modules.rbac.MyAccessContractTest.account;
import static com.finflow.modules.rbac.service.AccountApprovalService.Result.ALREADY_ACTIVE;
import static com.finflow.modules.rbac.service.AccountApprovalService.Result.ACTIVATED;
import static org.assertj.core.api.Assertions.*;
import static org.hamcrest.Matchers.hasItems;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
@Import(AccountApprovalIntegrationTest.BaselineAction.class)
class AccountApprovalIntegrationTest extends RbacTestSupport {
    private static final String BASELINE_ACTION = "/api/test/rbac/baseline-action";
    private static final String FEATURE = "RBAC:FEATURE_READ";
    private static final String REQUEST = "RBAC:REQUEST_CREATE";
    private static final String REGISTRATION_READ = "ADMIN:REGISTRATION_READ";
    private static final String REGISTRATION_DECIDE = "ADMIN:REGISTRATION_DECIDE";
    private static final String APPROVE = "RBAC:ACCOUNT_APPROVAL_APPLY";
    private static final String ADMIN_EMAIL = "admin@rbac.example.test";
    private static final String BACKFILL = "db/changelog/v1.1.0/v1.1.0-003-rbac-backfill.xml";

    @Autowired private AuditAttribution attribution;
    @Autowired private AccountApprovalService approvals;
    @Autowired private RbacAccessRepository access;
    @Autowired private UserRepository users;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private DataSource dataSource;
    @Autowired private MockMvc mvc;

    @AfterEach
    void clearAuthentication() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void atomicallyAppliesTheExactBaselineAndAuditsEveryChangeButNeverRegrantsOnRetry() throws Exception {
        assertThat(AopUtils.isAopProxy(approvals)).isTrue();
        UUID actor = authorizeApprover();
        String email = "activation@rbac.example.test";
        UUID pending = account(jdbc, email, "PENDING_APPROVAL", "END_USER");
        long revision = access.readBaseline().revision();

        assertThat(approvals.approvePendingEndUser(pending)).isEqualTo(ACTIVATED);
        assertThat(statusOf(pending)).isEqualTo("ACTIVE");
        var grants = access.listMemberGrants(pending);
        assertThat(grants).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrder(FEATURE, REQUEST);
        assertThat(grants).allSatisfy(grant -> {
            assertThat(grant.origin()).isEqualTo(RbacAccessRepository.GrantOrigin.BASELINE);
            assertThat(grant.baselineRevision()).isEqualTo(revision);
            assertThat(grant.requestId()).isNull();
        });
        var activationActor = jdbc.queryForObject("""
                SELECT modified_by FROM users_aud WHERE id = ? AND rev_type = 'UPDATE'
                  AND diff_data::jsonb #>> '{status,old}' = 'PENDING_APPROVAL'
                  AND diff_data::jsonb #>> '{status,new}' = 'ACTIVE'
                """, String.class, pending);
        assertThat(activationActor).isNotEqualTo(actor.toString());
        assertThat(activationActor).isEqualTo(attribution.protectedActor(actor));
        assertThat(jdbc.queryForList("""
                SELECT modified_by FROM rbac_member_grants_aud WHERE entity_id LIKE ? AND rev_type = 'INSERT'
                  AND diff_data #>> '{after,origin}' = 'BASELINE' AND diff_data #>> '{after,baseline_revision}' = ?
                """, String.class, pending + "/%", String.valueOf(revision)))
                .containsExactly(activationActor, activationActor);

        // Simulate a prospective policy change without relying on US4 services.
        jdbc.execute("ALTER TABLE rbac_privileges DISABLE TRIGGER rbac_catalog_migration_only");
        try {
            jdbc.update("INSERT INTO rbac_privileges VALUES ('TEST:NEW_DEFAULT', 'New default', true, false)");
        } finally {
            jdbc.execute("ALTER TABLE rbac_privileges ENABLE ALWAYS TRIGGER rbac_catalog_migration_only");
        }
        jdbc.update("INSERT INTO rbac_default_privileges VALUES ('TEST:NEW_DEFAULT')");
        jdbc.update("UPDATE rbac_default_policy SET revision = revision + 1 WHERE id = 1");
        try {
            assertThat(approvals.approvePendingEndUser(pending)).isEqualTo(ALREADY_ACTIVE);
            assertThat(access.listMemberGrants(pending)).isEqualTo(grants);
            assertThat(grantAuditCount(pending)).isEqualTo(2);
            assertThat(activationAuditCount(pending)).isEqualTo(1);

            UUID next = account(jdbc, "next-activation@rbac.example.test", "PENDING_APPROVAL", "END_USER");
            assertThat(approvals.approvePendingEndUser(next)).isEqualTo(ACTIVATED);
            var nextGrants = access.listMemberGrants(next);
            assertThat(nextGrants).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                    .containsExactlyInAnyOrder(FEATURE, REQUEST, "TEST:NEW_DEFAULT");
            assertThat(nextGrants).extracting(RbacAccessRepository.MemberGrant::baselineRevision)
                    .containsOnly(revision + 1);
            assertThat(grantAuditCount(next)).isEqualTo(3);
        } finally {
            jdbc.update("DELETE FROM rbac_default_privileges WHERE privilege_code = 'TEST:NEW_DEFAULT'");
        }

        var member = bearer(pending, email, List.of("END_USER"));
        mvc.perform(get("/api/v1/rbac/me/access").header(AUTHORIZATION, member.authorization()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.privileges", hasItems(FEATURE, REQUEST)));
        mvc.perform(get(BASELINE_ACTION).header(AUTHORIZATION, member.authorization())).andExpect(status().isNoContent());
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, member.authorization())).andExpect(status().isForbidden());
    }

    @Test
    void auditsOnlyGrantsActuallyInsertedWhenAnExistingGrantOverlaps() {
        authorizeApprover();
        UUID pending = account(jdbc, "overlap@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, baseline_revision)
                VALUES (?, ?, 'BASELINE', 1)
                """, pending, FEATURE);

        assertThat(approvals.approvePendingEndUser(pending)).isEqualTo(ACTIVATED);
        assertThat(access.listMemberGrants(pending)).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrder(FEATURE, REQUEST);
        assertThat(jdbc.queryForList("SELECT entity_id FROM rbac_member_grants_aud WHERE entity_id LIKE ?",
                String.class, pending + "/%")).containsExactly(pending + "/" + REQUEST);
        assertThat(activationAuditCount(pending)).isEqualTo(1);
    }

    @Test
    void registrationApprovalRecordsAfterStatusGrantsAndAuditAndReplaysAgainstCurrentAccount() {
        UUID actor = authorizeApprover();
        UUID pending = account(jdbc, "decision-approval@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        var baseline = access.readBaseline();
        var handler = new RegistrationDecisionHandler<String>() {
            @Override
            public Optional<String> replay(Account target) {
                assertThat(target.id()).isEqualTo(pending);
                return switch (target.status()) {
                    case "PENDING_APPROVAL" -> Optional.empty();
                    case "SUSPENDED" -> Optional.of("APPROVED/" + target.status());
                    default -> throw new AssertionError("Unexpected replay status");
                };
            }

            @Override
            public String record(Account transitioned, UUID actorId, Long revision) {
                assertThat(transitioned.id()).isEqualTo(pending);
                assertThat(transitioned.status()).isEqualTo("ACTIVE");
                assertThat(actorId).isEqualTo(actor);
                assertThat(revision).isEqualTo(baseline.revision());
                assertThat(approvalGrants(pending)).containsExactlyInAnyOrderElementsOf(baseline.privileges());
                assertThat(activationAuditCount(pending)).isEqualTo(1);
                assertThat(grantAuditCount(pending)).isEqualTo(baseline.privileges().size());
                return "APPROVED/ACTIVE";
            }
        };

        assertThat(approvals.decidePendingRegistration(pending, true, handler)).isEqualTo("APPROVED/ACTIVE");
        jdbc.update("UPDATE users SET status = 'SUSPENDED' WHERE id = ?", pending);
        assertThat(approvals.decidePendingRegistration(pending, false, handler)).isEqualTo("APPROVED/SUSPENDED");
        assertThat(activationAuditCount(pending)).isEqualTo(1);
        assertThat(grantAuditCount(pending)).isEqualTo(baseline.privileges().size());
    }

    @Test
    void registrationRejectionNeedsBothAdminPrivilegesButNotTheLegacyApprovalPrivilege() {
        String email = "decision-reviewer@rbac.example.test";
        UUID actor = account(jdbc, email, "ACTIVE", "ADMIN");
        UUID pending = account(jdbc, "decision-rejection@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        authenticate(actor, email, List.of("END_USER"));
        var handler = new RegistrationDecisionHandler<String>() {
            @Override
            public Optional<String> replay(Account target) {
                return "REJECTED".equals(target.status()) ? Optional.of("REJECTED") : Optional.empty();
            }

            @Override
            public String record(Account transitioned, UUID actorId, Long revision) {
                assertThat(transitioned.status()).isEqualTo("REJECTED");
                assertThat(actorId).isEqualTo(actor);
                assertThat(revision).isNull();
                assertThat(approvalGrants(pending)).isEmpty();
                assertThat(jdbc.queryForObject("""
                        SELECT modified_by FROM users_aud WHERE id = ? AND rev_type = 'UPDATE'
                          AND diff_data::jsonb #>> '{status,old}' = 'PENDING_APPROVAL'
                          AND diff_data::jsonb #>> '{status,new}' = 'REJECTED'
                        """, String.class, pending)).isEqualTo(attribution.protectedActor(actor));
                return transitioned.status();
            }
        };
        for (String privilege : List.of(REGISTRATION_READ, REGISTRATION_DECIDE)) {
            withoutAdminPrivilege(privilege, () -> assertThatThrownBy(
                    () -> approvals.decidePendingRegistration(pending, false, handler))
                    .isInstanceOf(AccessDeniedException.class));
        }
        assertUntouched(pending);
        withoutAdminPrivilege(APPROVE, () -> {
            assertThat(approvals.decidePendingRegistration(pending, false, handler)).isEqualTo("REJECTED");
            assertThatExceptionOfType(RbacProblemException.class)
                    .isThrownBy(() -> approvals.decidePendingRegistration(pending, true, handler))
                    .satisfies(problem -> assertThat(problem.getCode()).isEqualTo(Code.ACCESS_DENIED));
        });
        assertThat(statusOf(pending)).isEqualTo("REJECTED");
        assertThat(grantAuditCount(pending)).isZero();
        assertThat(activationAuditCount(pending)).isEqualTo(1);
    }

    @Test
    void registrationDecisionDoesNotInventEvidenceOrAcceptPreexistingGrants() {
        authorizeApprover();
        UUID historical = account(jdbc, "decision-historical@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        UUID anomalous = account(jdbc, "decision-anomalous@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        assertThat(approvals.approvePendingEndUser(historical)).isEqualTo(ACTIVATED);
        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, baseline_revision)
                VALUES (?, ?, 'BASELINE', 1)
                """, anomalous, FEATURE);
        var handler = new RegistrationDecisionHandler<String>() {
            @Override
            public Optional<String> replay(Account target) {
                return Optional.empty();
            }

            @Override
            public String record(Account transitioned, UUID actorId, Long revision) {
                throw new AssertionError("No new decision should be recorded");
            }
        };
        for (boolean approve : List.of(true, false)) {
            assertThatExceptionOfType(RbacProblemException.class)
                    .isThrownBy(() -> approvals.decidePendingRegistration(historical, approve, handler))
                    .satisfies(problem -> assertThat(problem.getCode()).isEqualTo(Code.REQUEST_NO_LONGER_ELIGIBLE));
            assertThatExceptionOfType(RbacProblemException.class)
                    .isThrownBy(() -> approvals.decidePendingRegistration(anomalous, approve, handler))
                    .satisfies(problem -> assertThat(problem.getCode()).isEqualTo(Code.RBAC_UNAVAILABLE));
        }
        assertThat(statusOf(anomalous)).isEqualTo("PENDING_APPROVAL");
        assertThat(approvalGrants(anomalous)).containsExactly(FEATURE);
        assertThat(activationAuditCount(anomalous)).isZero();
        assertThat(grantAuditCount(anomalous)).isZero();
    }

    @Test
    void failingToRecordRegistrationEvidenceRollsBackStatusGrantsAndAudit() {
        authorizeApprover();
        UUID pending = account(jdbc, "decision-rollback@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        var handler = new RegistrationDecisionHandler<String>() {
            @Override
            public Optional<String> replay(Account target) {
                return Optional.empty();
            }

            @Override
            public String record(Account transitioned, UUID actorId, Long revision) {
                assertThat(statusOf(pending)).isEqualTo("ACTIVE");
                assertThat(approvalGrants(pending)).isNotEmpty();
                assertThat(activationAuditCount(pending)).isEqualTo(1);
                throw new IllegalStateException("Evidence write failed");
            }
        };
        assertThatThrownBy(() -> approvals.decidePendingRegistration(pending, true, handler))
                .isInstanceOf(IllegalStateException.class).hasMessage("Evidence write failed");
        assertUntouched(pending);
    }

    @Test
    void deniesMissingLivePrivilegeAndSelfApprovalWithoutMutatingTheTarget() {
        UUID pending = account(jdbc, "denied-target@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        String email = "reviewer@rbac.example.test";
        UUID reviewer = account(jdbc, email, "ACTIVE", "END_USER");
        authenticate(reviewer, email, List.of("SUPER_ADMIN"));
        assertThatThrownBy(() -> approvals.approvePendingEndUser(pending)).isInstanceOf(AccessDeniedException.class);
        assertUntouched(pending);

        UUID actor = authorizeApprover();
        assertProblem(Code.ACCESS_DENIED, actor);
        assertThat(statusOf(actor)).isEqualTo("ACTIVE");
        assertThat(grantAuditCount(actor)).isZero();
    }

    @Test
    void missingOrIneligibleTargetsCannotBeActivated() {
        authorizeApprover();
        UUID wrongRole = account(jdbc, "wrong-role@rbac.example.test", "PENDING_APPROVAL", "ADMIN");
        UUID inactive = account(jdbc, "inactive@rbac.example.test", "SUSPENDED", "END_USER");
        assertProblem(Code.RESOURCE_NOT_FOUND, UUID.randomUUID());
        assertProblem(Code.RBAC_ROLE_CHANGED, wrongRole);
        assertUntouched(wrongRole);
        assertProblem(Code.REQUEST_NO_LONGER_ELIGIBLE, inactive);
        assertThat(statusOf(inactive)).isEqualTo("SUSPENDED");
        assertThat(access.listMemberGrants(inactive)).isEmpty();
        assertThat(activationAuditCount(inactive)).isZero();
    }

    @Test
    void auditInsertFailureRollsBackBothGrantsAndActivation() {
        authorizeApprover();
        UUID pending = account(jdbc, "audit-failure@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        jdbc.execute("""
                ALTER TABLE rbac_member_grants_aud ADD CONSTRAINT reject_test_audit
                  CHECK (entity_id <> '%s/%s') NOT VALID
                """.formatted(pending, REQUEST));
        try {
            assertThatThrownBy(() -> approvals.approvePendingEndUser(pending))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("Could not append audit revision");
        } finally {
            jdbc.execute("ALTER TABLE rbac_member_grants_aud DROP CONSTRAINT reject_test_audit");
        }
        assertUntouched(pending);
    }

    @Test
    void migrationBackfillTouchesOnlyLegacyActiveEndUsers() throws Exception {
        UUID legacy = account(jdbc, "legacy@rbac.example.test", "ACTIVE", "END_USER");
        UUID pending = account(jdbc, "legacy-pending@rbac.example.test", "PENDING_APPROVAL", "END_USER");
        UUID admin = account(jdbc, "legacy-admin@rbac.example.test", "ACTIVE", "ADMIN");
        try (var connection = dataSource.getConnection();
             var migration = new Liquibase(BACKFILL, new ClassLoaderResourceAccessor(), new JdbcConnection(connection))) {
            migration.rollback(1, new Contexts(), new LabelExpression());
            migration.update(new Contexts(), new LabelExpression());
        }
        assertThat(access.listMemberGrants(legacy)).extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrder(FEATURE, REQUEST);
        assertThat(grantAuditCount(legacy)).isEqualTo(2);
        assertUntouched(pending);
        assertThat(access.listMemberGrants(admin)).isEmpty();
        assertThat(grantAuditCount(admin)).isZero();
    }

    private List<String> approvalGrants(UUID id) {
        return access.listMemberGrants(id).stream().map(RbacAccessRepository.MemberGrant::privilegeCode).toList();
    }

    private void withoutAdminPrivilege(String privilege, Runnable action) {
        assertThat(jdbc.update("DELETE FROM rbac_role_privileges WHERE role_name = 'ADMIN' AND privilege_code = ?",
                privilege)).isEqualTo(1);
        try {
            action.run();
        } finally {
            jdbc.update("INSERT INTO rbac_role_privileges (role_name, privilege_code) VALUES ('ADMIN', ?)", privilege);
        }
    }

    private UUID authorizeApprover() {
        UUID id = users.findUserByEmail(ADMIN_EMAIL).orElseThrow().getId();
        authenticate(id, ADMIN_EMAIL, List.of("END_USER")); // The current privilege, not the snapshot, authorizes.
        return id;
    }

    private void authenticate(UUID id, String email, List<String> snapshot) {
        var principal = new UserPrincipal(id, email, bearer(id, email, snapshot).sessionId(), snapshot);
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
        SecurityContextHolder.setContext(context);
    }

    private void assertProblem(Code code, UUID target) {
        assertThatExceptionOfType(RbacProblemException.class).isThrownBy(() -> approvals.approvePendingEndUser(target))
                .satisfies(problem -> assertThat(problem.getCode()).isEqualTo(code));
    }

    private void assertUntouched(UUID pending) {
        assertThat(statusOf(pending)).isEqualTo("PENDING_APPROVAL");
        assertThat(access.listMemberGrants(pending)).isEmpty();
        assertThat(grantAuditCount(pending)).isZero();
        assertThat(activationAuditCount(pending)).isZero();
    }

    private String statusOf(UUID id) {
        return jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, id);
    }

    private long activationAuditCount(UUID id) {
        return jdbc.queryForObject("SELECT count(*) FROM users_aud WHERE id = ? AND rev_type = 'UPDATE'",
                Long.class, id);
    }

    private long grantAuditCount(UUID id) {
        return jdbc.queryForObject("SELECT count(*) FROM rbac_member_grants_aud WHERE entity_id LIKE ?",
                Long.class, id + "/%");
    }

    @TestComponent
    @RestController
    static class BaselineAction {
        @GetMapping(BASELINE_ACTION)
        @PreAuthorize("@rbacPrivileges.allows(authentication, '" + FEATURE + "')")
        @ResponseStatus(HttpStatus.NO_CONTENT)
        public void execute() {}
    }
}
