package com.finflow.modules.rbac.audit;

import com.finflow.core.audit.ModuleAuditCoverage;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Registers all RBAC-owned shadow audit tables and {@code user_roles_aud} into the shared
 * {@link com.finflow.core.audit.AuditCoverageRegistry} without claiming Foundation's {@code users_aud}.
 */
@Component
public class RbacAuditCoverage implements ModuleAuditCoverage {

    public static final String MODULE = "rbac";

    private static final List<AuditedTable> TABLES = List.of(
            rbacTable("rbac_privileges", "rbac_privileges_aud"),
            rbacTable("rbac_role_privileges", "rbac_role_privileges_aud"),
            rbacTable("rbac_default_policy", "rbac_default_policy_aud"),
            rbacTable("rbac_default_privileges", "rbac_default_privileges_aud"),
            rbacTable("rbac_member_grants", "rbac_member_grants_aud"),
            rbacTable("rbac_requests", "rbac_requests_aud"),
            rbacTable("user_roles", "user_roles_aud")
    );

    private static AuditedTable rbacTable(String domainTable, String shadowTable) {
        return new AuditedTable(MODULE, domainTable, shadowTable, "entity_id", true, true);
    }

    @Override
    public String moduleName() {
        return MODULE;
    }

    @Override
    public List<AuditedTable> tables() {
        return TABLES;
    }
}
