package com.finflow.modules.admin.audit;

import com.finflow.core.audit.ModuleAuditCoverage;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class AdminAuditCoverage implements ModuleAuditCoverage {
    public static final String MODULE = "admin";

    @Override
    public String moduleName() {
        return MODULE;
    }

    @Override
    public List<AuditedTable> tables() {
        return List.of(
                new AuditedTable(MODULE, "admin_registration_decisions",
                        "admin_registration_decisions_aud", "entity_id", true, true),
                new AuditedTable(MODULE, "admin_lifecycle_actions",
                        "admin_lifecycle_actions_aud", "entity_id", true, true),
                new AuditedTable(MODULE, "admin_authentication_policy",
                        "admin_authentication_policy_aud", "entity_id", true, true));
    }
}
