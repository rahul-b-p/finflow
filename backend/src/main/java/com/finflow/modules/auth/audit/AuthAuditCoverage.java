package com.finflow.modules.auth.audit;

import com.finflow.core.audit.ModuleAuditCoverage;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class AuthAuditCoverage implements ModuleAuditCoverage {
    public static final String MODULE = "auth";

    @Override
    public String moduleName() {
        return MODULE;
    }

    @Override
    public List<AuditedTable> tables() {
        return List.of(
                new AuditedTable(MODULE, "federated_identities", "federated_identities_aud", "id", false, true),
                new AuditedTable(MODULE, "user_totp_credentials", "user_totp_credentials_aud", "id", false, true));
    }
}
