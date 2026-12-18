package com.finflow.modules.rbac;

import com.finflow.core.audit.AuditCoverageRegistry;
import com.finflow.core.audit.ModuleAuditCoverage;
import com.finflow.core.audit.ModuleAuditCoverage.AuditedTable;
import com.finflow.modules.auth.audit.AuthAuditCoverage;
import com.finflow.modules.foundation.audit.FoundationAuditCoverage;
import com.finflow.modules.rbac.audit.RbacAuditCoverage;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DirtiesContext
class RbacAuditCoverageIntegrationTest extends RbacTestSupport {

    private static final List<String> EXPECTED_SHADOWS = List.of(
            "rbac_privileges_aud",
            "rbac_role_privileges_aud",
            "rbac_default_policy_aud",
            "rbac_default_privileges_aud",
            "rbac_member_grants_aud",
            "rbac_requests_aud",
            "user_roles_aud"
    );

    @Autowired private AuditCoverageRegistry registry;
    @Autowired private JdbcTemplate jdbc;

    @Test
    void liveRegistryContainsAllRbacAndUserRoleShadowsBackedByAppendOnlyPostgresTables() {
        var rbacTables = registry.tablesForModule(RbacAuditCoverage.MODULE);
        assertThat(rbacTables).extracting(AuditedTable::shadowTable)
                .containsExactlyInAnyOrderElementsOf(EXPECTED_SHADOWS);
        assertThat(registry.shadowTables()).containsAll(EXPECTED_SHADOWS);
        assertThat(registry.tablesForModule(FoundationAuditCoverage.MODULE))
                .containsExactly(new AuditedTable("foundation", "users", "users_aud", "id", false, true));
        assertThat(registry.tablesForModule(AuthAuditCoverage.MODULE)).containsExactlyInAnyOrder(
                new AuditedTable("auth", "federated_identities", "federated_identities_aud", "id", false, true),
                new AuditedTable("auth", "user_totp_credentials", "user_totp_credentials_aud", "id", false, true));

        for (AuditedTable table : rbacTables) {
            assertThat(table.jsonbDiff()).isTrue();
            assertThat(table.appendOnly()).isTrue();
            assertThat(table.entityKeyColumn()).isEqualTo("entity_id");

            Integer triggers = jdbc.queryForObject("""
                    SELECT count(*) FROM pg_trigger t
                    JOIN pg_class c ON c.oid = t.tgrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = current_schema()
                      AND c.relname = ?
                      AND t.tgname = 'rbac_audit_append_only'
                      AND NOT t.tgisinternal
                    """, Integer.class, table.shadowTable());
            assertThat(triggers).isEqualTo(1);

            String diffType = jdbc.queryForObject("""
                    SELECT data_type FROM information_schema.columns
                     WHERE table_schema = current_schema()
                       AND table_name = ?
                       AND column_name = 'diff_data'
                    """, String.class, table.shadowTable());
            assertThat(diffType).isEqualTo("jsonb");
        }
    }

    @Test
    void registryRejectsDuplicateShadowClaimsAtStartup() {
        ModuleAuditCoverage first = new RbacAuditCoverage();
        ModuleAuditCoverage duplicate = new ModuleAuditCoverage() {
            @Override public String moduleName() { return "other"; }
            @Override public List<AuditedTable> tables() {
                return List.of(new AuditedTable("other", "user_roles", "user_roles_aud", "entity_id", true, true));
            }
        };
        assertThatThrownBy(() -> new AuditCoverageRegistry(List.of(first, duplicate)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("user_roles_aud");
    }
}
