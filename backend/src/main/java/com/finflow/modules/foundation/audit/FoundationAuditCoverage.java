package com.finflow.modules.foundation.audit;

import com.finflow.core.audit.ModuleAuditCoverage;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class FoundationAuditCoverage implements ModuleAuditCoverage {
    public static final String MODULE = "foundation";

    @Override
    public String moduleName() {
        return MODULE;
    }

    @Override
    public List<AuditedTable> tables() {
        return List.of(new AuditedTable(MODULE, "users", "users_aud", "id", false, true));
    }
}
