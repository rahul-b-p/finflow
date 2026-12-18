package com.finflow.core.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import com.finflow.core.crypto.CryptoUtils;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.entity.FederatedIdentity;
import com.finflow.modules.auth.entity.UserTotpCredential;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.rbac.audit.RbacAuditWriter;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DataJpaTest(showSql = false)
@ActiveProfiles("test")
@Import({AuditInterceptor.class, EntityDiffGenerator.class, EntityAuditService.class, AuditAttribution.class, RbacAuditWriter.class})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class AuditCaptureIntegrationTest {

    @Autowired private EntityManager entities;
    @Autowired private PlatformTransactionManager transactionManager;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private EntityAuditService audit;
    @Autowired private AuditAttribution attribution;
    @Autowired private RbacAuditWriter rbacAudit;
    private TransactionTemplate tx;

    @BeforeEach
    void createShadows() {
        CryptoUtils.init("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=");
        tx = new TransactionTemplate(transactionManager);
        for (String shadow : List.of("users_aud", "user_totp_credentials_aud", "federated_identities_aud")) {
            jdbc.execute("DROP TABLE IF EXISTS " + shadow);
            jdbc.execute("CREATE TABLE " + shadow + """
                     (audit_id bigint generated always as identity primary key, id uuid not null,
                      rev_type varchar(10) not null, diff_data clob not null, modified_by varchar(100) not null,
                      ip_address varchar(45), rev_timestamp timestamp with time zone not null)
                    """);
        }
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
        RequestContextHolder.resetRequestAttributes();
        MDC.remove("clientIp");
    }

    @Test
    void capturesOneInsertUpdateAndDeleteWithStableAttributionAtCommit() throws Exception {
        var actor = UUID.randomUUID();
        var principal = new UserPrincipal(actor, "actor@example.test", "session", List.of());
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()));
        remote("192.0.2.77");
        UUID id = insertUser();
        remote("192.0.2.108");
        tx.executeWithoutResult(ignored -> {
            var user = entities.find(User.class, id);
            user.setStatus("SUSPENDED");
            user.setEmail("updated@example.test");
        });
        tx.executeWithoutResult(ignored -> entities.remove(entities.getReference(User.class, id)));

        var rows = jdbc.queryForList("SELECT rev_type, modified_by, ip_address, diff_data FROM users_aud WHERE id = ? ORDER BY audit_id", id);
        assertThat(rows).extracting(row -> row.get("rev_type")).containsExactly("INSERT", "UPDATE", "DELETE");
        assertThat(rows).allSatisfy(row -> {
            assertThat(row.get("modified_by")).isEqualTo(attribution.protectedActor(actor)).isNotEqualTo(actor.toString());
            assertThat(row.get("ip_address")).isEqualTo("192.0.2.0/24");
        });
        var json = new ObjectMapper();
        assertThat(json.readTree(diff(rows.get(0))).at("/passwordHash/new").asText()).isEqualTo("[PASSWORD_MASKED]");
        assertThat(json.readTree(diff(rows.get(1)))).isEqualTo(json.readTree("""
                {"status":{"old":"ACTIVE","new":"SUSPENDED"},"email":{"old":"[PII_MASKED]","new":"[PII_MASKED]"}}
                """));
        assertThat(json.readTree(diff(rows.get(2))).at("/status/old").asText()).isEqualTo("SUSPENDED");
        assertThat(json.readTree(diff(rows.get(2))).at("/status/new").isNull()).isTrue();
    }

    @Test
    void mapsAuthShadowsAndRecordsMaskedSecretChangesWithoutLinkIdentifiers() {
        UUID userId = insertUser();
        UUID totpId = tx.execute(ignored -> {
            var identity = new FederatedIdentity(userId, "GOOGLE", "provider-subject", "fed@example.test");
            entities.persist(identity);
            var totp = new UserTotpCredential(userId, "old-secret");
            entities.persist(totp);
            return totp.getId();
        });
        tx.executeWithoutResult(ignored -> {
            var totp = entities.find(UserTotpCredential.class, totpId);
            totp.setSecret("new-secret");
            totp.setConfirmedAt(Instant.parse("2026-12-18T12:00:00Z"));
        });

        assertThat(jdbc.queryForObject("SELECT diff_data FROM federated_identities_aud", String.class))
                .contains("GOOGLE", "[PII_MASKED]").doesNotContain("providerSub", "userId", "fed@example.test", userId.toString());
        assertThat(jdbc.queryForObject("SELECT diff_data FROM user_totp_credentials_aud WHERE rev_type = 'UPDATE'", String.class))
                .contains("\"secret\":{\"old\":\"[SECRET_MASKED]\",\"new\":\"[SECRET_MASKED]\"}", "2026-12-18T12:00:00Z")
                .doesNotContain("old-secret", "new-secret", "userId", userId.toString());
    }

    @Test
    void jdbcActivationWritesOnceAndSharesAttributionWithTheListener() {
        UUID actor = UUID.randomUUID();
        var principal = new UserPrincipal(actor, "actor@example.test", "session", List.of());
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()));
        remote("2001:db8:ab:3::10");
        UUID id = insertUser("PENDING_APPROVAL");

        tx.executeWithoutResult(ignored -> {
            entities.find(User.class, id); // A managed account is present but is not changed by the JDBC path.
            jdbc.update("UPDATE users SET status = 'ACTIVE' WHERE id = ?", id);
            rbacAudit.record("users", id.toString(), "UPDATE", Map.of("status", "PENDING_APPROVAL"),
                    Map.of("status", "ACTIVE"), actor);
        });

        var rows = jdbc.queryForList("SELECT rev_type, modified_by, ip_address FROM users_aud WHERE id = ? ORDER BY audit_id", id);
        assertThat(rows).extracting(row -> row.get("rev_type")).containsExactly("INSERT", "UPDATE");
        assertThat(rows).allSatisfy(row -> {
            assertThat(row.get("modified_by")).isEqualTo(attribution.protectedActor(actor));
            assertThat(row.get("ip_address")).isEqualTo("2001:db8:ab::/48");
        });
    }

    @Test
    void rollingBackAfterFlushAlsoRollsBackTheAuditAppend() {
        UUID id = insertUser();
        tx.executeWithoutResult(status -> {
            entities.find(User.class, id).setStatus("SUSPENDED");
            entities.flush();
            assertThat(jdbc.queryForList("SELECT rev_type FROM users_aud WHERE id = ? ORDER BY audit_id", String.class, id))
                    .containsExactly("INSERT", "UPDATE");
            status.setRollbackOnly();
        });

        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, id)).isEqualTo("ACTIVE");
        assertThat(jdbc.queryForList("SELECT rev_type FROM users_aud WHERE id = ?", String.class, id)).containsExactly("INSERT");
    }

    @Test
    void rejectsDirectAppendOutsideATransactionAndRollsBackBusinessUpdateOnAuditFailure() {
        UUID id = insertUser();
        assertThatThrownBy(() -> audit.appendRevision(RevisionTarget.USERS, id.toString(), "UPDATE", Map.of(), null))
                .isInstanceOf(IllegalTransactionStateException.class);
        jdbc.execute("ALTER TABLE users_aud ADD CHECK (rev_type <> 'UPDATE')");

        assertThatThrownBy(() -> tx.executeWithoutResult(ignored -> entities.find(User.class, id).setStatus("SUSPENDED")))
                .hasRootCauseMessage("Could not append audit revision to USERS");
        assertThat(jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, id)).isEqualTo("ACTIVE");
        assertThat(jdbc.queryForList("SELECT rev_type FROM users_aud WHERE id = ?", String.class, id)).containsExactly("INSERT");
    }

    private UUID insertUser() {
        return insertUser("ACTIVE");
    }

    private UUID insertUser(String status) {
        return tx.execute(ignored -> {
            var user = new User();
            user.setStatus(status);
            user.setEmail(UUID.randomUUID() + "@example.test");
            user.setFirstName("Private");
            user.setLastName("Name");
            user.setPasswordHash("private-hash");
            entities.persist(user);
            return user.getId();
        });
    }

    private static String diff(Map<String, Object> row) {
        return (String) row.get("diff_data");
    }

    private void remote(String address) {
        var request = new MockHttpServletRequest();
        request.setRemoteAddr(address);
        request.addHeader("X-Forwarded-For", "203.0.113.8");
        MDC.put("clientIp", "203.0.113.8");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    }
}
