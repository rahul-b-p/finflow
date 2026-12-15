package com.finflow.modules.rbac;

import com.finflow.core.crypto.CryptoUtils;
import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.persistence.RbacAccessRepository.MemberGrant;
import com.finflow.modules.rbac.service.AccountApprovalService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.finflow.modules.rbac.MyAccessContractTest.account;
import static com.finflow.modules.rbac.RbacPolicyContractTest.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
class RbacPolicyIntegrationTest extends RbacTestSupport {
    private static final String NEW_DEFAULT = "TEST:NEW_POLICY_DEFAULT";

    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private RbacAccessRepository access;
    @Autowired private AccountApprovalService approvals;
    @Autowired private IdObfuscationService ids;
    @Autowired private PlatformTransactionManager transactions;

    @Test
    void prospectiveDefaultsAndRoleRoundTripReconcileGrantsAndAuditOnlyChanges() throws Exception {
        var actor = active("policy-manager", "SUPER_ADMIN");
        registerRequestableCapability();
        addDefaultChoice();
        var member = approve(actor, "existing-member");
        var oldBaseline = access.readBaseline();
        String initialGrants = REQUESTABLE_CAPABILITY.code();
        UUID request = jdbc.queryForObject("""
                INSERT INTO rbac_requests (requester_id, privilege_code, reason, status, reviewer_id, decided_at)
                VALUES (?, ?, ?, 'APPROVED', ?, now()) RETURNING id
                """, UUID.class, member.id(), initialGrants, CryptoUtils.encrypt("private reason"), actor.id());
        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, request_id)
                VALUES (?, ?, 'REQUEST', ?)
                """, member.id(), initialGrants, request);
        var originalGrants = access.listMemberGrants(member.id());
        long nextRevision = oldBaseline.revision() + 1;
        String replacement = MINIMUM + ",\"" + NEW_DEFAULT + "\"";
        replace(actor, oldBaseline.revision(), replacement).andExpect(status().isOk())
                .andExpect(jsonPath("$.revision").value(nextRevision));
        replace(actor, oldBaseline.revision(), replacement).andExpect(status().isConflict());
        replace(actor, nextRevision, replacement).andExpect(status().isOk())
                .andExpect(jsonPath("$.revision").value(nextRevision));
        assertThat(access.listMemberGrants(member.id())).isEqualTo(originalGrants);
        assertThat(jdbc.queryForList("""
                SELECT diff_data #>> '{after,privilege_code}' FROM rbac_default_privileges_aud WHERE entity_id = ?
                """, String.class, NEW_DEFAULT)).containsExactly(NEW_DEFAULT);
        assertThat(jdbc.queryForList("""
                SELECT modified_by FROM rbac_default_policy_aud
                 WHERE rev_type = 'UPDATE' AND diff_data #>> '{before,revision}' = ? AND diff_data #>> '{after,revision}' = ?
                """, String.class, Long.toString(oldBaseline.revision()), Long.toString(nextRevision)))
                .singleElement().satisfies(ciphertext -> assertThat(CryptoUtils.decrypt(ciphertext)).isEqualTo(actor.id().toString()));
        var newMember = approve(actor, "future-member");
        assertNewBaseline(newMember.id(), nextRevision);

        var originalToken = bearer(member.id(), member.email(), List.of("END_USER"));
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, originalToken.authorization())).andExpect(status().isNoContent());
        assign(actor, member.id(), "END_USER", "ADMIN").andExpect(status().isOk());
        assertThat(access.listMemberGrants(member.id())).isEmpty();
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, originalToken.authorization())).andExpect(status().isForbidden());
        assign(actor, member.id(), "ADMIN", "ADMIN").andExpect(status().isOk());
        assign(actor, member.id(), "ADMIN", "END_USER").andExpect(status().isOk());
        assign(actor, member.id(), "END_USER", "END_USER").andExpect(status().isOk());
        assertNewBaseline(member.id(), nextRevision);
        mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, originalToken.authorization())).andExpect(status().isForbidden());
        assertThat(jdbc.queryForList("SELECT status FROM rbac_requests WHERE id = ?", String.class, request)).containsExactly("APPROVED");
        assertThat(jdbc.queryForList("""
                SELECT (diff_data #>> '{before,role_name}') || '->' || (diff_data #>> '{after,role_name}')
                  FROM user_roles_aud WHERE entity_id = ? ORDER BY audit_id
                """, String.class, member.id().toString())).containsExactly("END_USER->ADMIN", "ADMIN->END_USER");
        assertThat(jdbc.queryForList("""
                SELECT modified_by FROM user_roles_aud WHERE entity_id = ? AND ip_address IS NOT NULL AND ip_address <> '127.0.0.1'
                """, String.class, member.id().toString())).hasSize(2).allSatisfy(ciphertext -> {
            assertThat(ciphertext).isNotEqualTo(actor.id().toString());
            assertThat(CryptoUtils.decrypt(ciphertext)).isEqualTo(actor.id().toString());
        });
        assertThat(jdbc.queryForList("""
                SELECT rev_type || ':' || coalesce(diff_data #>> '{after,privilege_code}', diff_data #>> '{before,privilege_code}')
                  FROM rbac_member_grants_aud WHERE entity_id LIKE ?
                """, String.class, member.id() + "/%"))
                .containsExactlyInAnyOrder("INSERT:" + FEATURE, "INSERT:" + REQUEST, "DELETE:" + FEATURE,
                        "DELETE:" + REQUEST, "DELETE:" + initialGrants, "INSERT:" + FEATURE, "INSERT:" + REQUEST,
                        "INSERT:" + NEW_DEFAULT);
        replace(actor, nextRevision, MINIMUM).andExpect(status().isOk()).andExpect(jsonPath("$.revision").value(nextRevision + 1));
        assertThat(jdbc.queryForList("""
                SELECT diff_data #>> '{before,privilege_code}' FROM rbac_default_privileges_aud
                 WHERE entity_id = ? AND rev_type = 'DELETE'
                """, String.class, NEW_DEFAULT)).containsExactly(NEW_DEFAULT);
        assertNewBaseline(member.id(), nextRevision);
    }

    @Test
    void failedAuditRollsBackDefaultsAndRoleMutations() throws Exception {
        var actor = active("rollback-actor", "SUPER_ADMIN");
        var member = approve(actor, "rollback-member");
        var baseline = access.readBaseline();
        var original = access.listMemberGrants(member.id());
        addDefaultChoice();
        long policyAuditCount = jdbc.queryForObject("SELECT count(*) FROM rbac_default_policy_aud", Long.class);
        jdbc.execute("ALTER TABLE rbac_default_policy_aud ADD CONSTRAINT reject_policy CHECK (rev_type <> 'UPDATE') NOT VALID");
        try {
            replace(actor, baseline.revision(), MINIMUM + ",\"" + NEW_DEFAULT + "\"").andExpect(status().is5xxServerError());
        } finally {
            jdbc.execute("ALTER TABLE rbac_default_policy_aud DROP CONSTRAINT reject_policy");
        }
        assertThat(access.readBaseline()).isEqualTo(baseline);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM rbac_default_policy_aud", Long.class)).isEqualTo(policyAuditCount);

        jdbc.execute("ALTER TABLE rbac_member_grants_aud ADD CONSTRAINT reject_grant_delete CHECK (rev_type <> 'DELETE') NOT VALID");
        try {
            assign(actor, member.id(), "END_USER", "ADMIN").andExpect(status().is5xxServerError());
        } finally {
            jdbc.execute("ALTER TABLE rbac_member_grants_aud DROP CONSTRAINT reject_grant_delete");
        }
        assertThat(access.listMemberGrants(member.id())).isEqualTo(original);
        assertThat(jdbc.queryForObject("SELECT role_name FROM user_roles WHERE user_id = ?", String.class, member.id())).isEqualTo("END_USER");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM user_roles_aud WHERE entity_id = ?", Long.class, member.id().toString())).isZero();
    }

    @Test
    void concurrentCrossDemotionsCannotRemoveTheLastActiveSuperAdmin() throws Exception {
        var first = active("cross-demote-first", "SUPER_ADMIN");
        var second = active("cross-demote-second", "SUPER_ADMIN");
        assign(first, first.id(), "SUPER_ADMIN", "END_USER").andExpect(status().isForbidden());
        // Isolate the invariant even if other tests have created additional administrators.
        var otherIds = jdbc.queryForList("""
                SELECT u.id FROM users u JOIN user_roles r ON r.user_id = u.id
                 WHERE r.role_name = 'SUPER_ADMIN' AND u.status = 'ACTIVE' AND u.id NOT IN (?, ?)
                """, UUID.class, first.id(), second.id());
        otherIds.forEach(id -> jdbc.update("UPDATE users SET status = 'SUSPENDED' WHERE id = ?", id));
        var executor = Executors.newFixedThreadPool(2);
        try {
            var ready = new CountDownLatch(2);
            var start = new CountDownLatch(1);
            var a = executor.submit(() -> crossDemote(first, second, ready, start));
            var b = executor.submit(() -> crossDemote(second, first, ready, start));
            try {
                assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            } finally {
                start.countDown();
            }
            assertThat(List.of(a.get(15, TimeUnit.SECONDS), b.get(15, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(200, 403);
            assertThat(jdbc.queryForObject("""
                    SELECT count(*) FROM users u JOIN user_roles r ON r.user_id = u.id
                     WHERE u.status = 'ACTIVE' AND r.role_name = 'SUPER_ADMIN'
                    """, Long.class)).isEqualTo(1L);
        } finally {
            executor.shutdownNow();
            otherIds.forEach(id -> jdbc.update("UPDATE users SET status = 'ACTIVE' WHERE id = ?", id));
        }
    }

    private int crossDemote(Actor actor, Actor target, CountDownLatch ready, CountDownLatch start) throws Exception {
        ready.countDown();
        if (!start.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Concurrent assignments did not start");
        return assign(actor, target.id(), "SUPER_ADMIN", "ADMIN").andReturn().getResponse().getStatus();
    }

    private void assertNewBaseline(UUID member, long revision) {
        var grants = access.listMemberGrants(member);
        assertThat(grants).extracting(MemberGrant::privilegeCode).containsExactlyInAnyOrder(FEATURE, REQUEST, NEW_DEFAULT);
        assertThat(grants).extracting(MemberGrant::baselineRevision).containsOnly(revision);
    }

    private void addDefaultChoice() {
        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            jdbc.execute("ALTER TABLE rbac_privileges DISABLE TRIGGER rbac_catalog_migration_only");
            jdbc.update("INSERT INTO rbac_privileges VALUES (?, 'Future default fixture', true, false) ON CONFLICT DO NOTHING", NEW_DEFAULT);
            jdbc.execute("ALTER TABLE rbac_privileges ENABLE ALWAYS TRIGGER rbac_catalog_migration_only");
        });
    }

    private Actor approve(Actor actor, String label) {
        String email = label + "@rbac.test";
        UUID id = account(jdbc, email, "PENDING_APPROVAL", "END_USER");
        var principal = new UserPrincipal(actor.id(), actor.email(), actor.bearer().sessionId(), List.of("END_USER"));
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
        SecurityContextHolder.setContext(context);
        try {
            approvals.approvePendingEndUser(id);
        } finally {
            SecurityContextHolder.clearContext();
        }
        return new Actor(id, email, null);
    }

    private Actor active(String label, String role) {
        String email = label + "@rbac.test";
        UUID id = account(jdbc, email, "ACTIVE", role);
        return new Actor(id, email, bearer(id, email, List.of(role)));
    }

    private ResultActions replace(Actor actor, long revision, String privileges) throws Exception {
        return mvc.perform(put(DEFAULTS).header(AUTHORIZATION, actor.bearer().authorization()).contentType(APPLICATION_JSON)
                .content(defaults(revision, privileges)));
    }

    private ResultActions assign(Actor actor, UUID account, String expected, String role) throws Exception {
        String ref = ids.obfuscateScoped(account, actor.bearer().sessionEncryptionKey(), "finflow:rbac:account:v1");
        return mvc.perform(put(rolePath(ref)).header(AUTHORIZATION, actor.bearer().authorization()).contentType(APPLICATION_JSON)
                .content(role(expected, role)).with(request -> { request.setRemoteAddr("127.0.0.1"); return request; }));
    }

    private record Actor(UUID id, String email, Bearer bearer) {}
}
