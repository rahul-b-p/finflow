package com.finflow.modules.rbac.service;

import com.finflow.core.exception.RbacProblemException;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.rbac.audit.RbacAuditWriter;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.persistence.RbacAccessRepository.Baseline;
import com.finflow.modules.rbac.persistence.RbacAccessRepository.Privilege;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import org.springframework.dao.DataAccessException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.finflow.core.exception.RbacProblemException.Code.*;

@Service
public class DefaultPolicyService {
    public static final String DEFAULTS_WRITE = "RBAC:DEFAULTS_WRITE";

    public record Policy(Baseline baseline, List<Privilege> eligible) {}

    private final RbacPrivilegeEvaluator privileges;
    private final RbacIdentityPort identities;
    private final RbacAccessRepository access;
    private final RbacAuditWriter audit;

    public DefaultPolicyService(RbacPrivilegeEvaluator privileges, RbacIdentityPort identities,
                                RbacAccessRepository access, RbacAuditWriter audit) {
        this.privileges = privileges;
        this.identities = identities;
        this.access = access;
        this.audit = audit;
    }

    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + DEFAULTS_WRITE + "')")
    public Policy current() {
        try {
            return policy(access.readBaseline());
        } catch (DataAccessException | IllegalStateException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }

    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + DEFAULTS_WRITE + "')")
    @Transactional
    public Policy replace(long expectedRevision, Collection<String> selected) {
        if (expectedRevision < 1 || selected == null) {
            throw new RbacProblemException(VALIDATION_FAILED);
        }
        UUID actor = privileges.actor().getUserId();
        try {
            access.lockBaseline();
            identities.lockAccounts(List.of(actor));
            privileges.require(DEFAULTS_WRITE);

            RbacAccessRepository.BaselineChange change;
            try {
                change = access.replaceBaseline(expectedRevision, selected)
                        .orElseThrow(() -> new RbacProblemException(RBAC_POLICY_CHANGED));
            } catch (IllegalArgumentException invalidSelection) {
                throw new RbacProblemException(VALIDATION_FAILED);
            }
            if (change.changed()) {
                recordChanges(change.before(), change.after(), actor);
            }
            return policy(change.after());
        } catch (DataAccessException | IllegalStateException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }

    private Policy policy(Baseline baseline) {
        return new Policy(baseline, access.listDefaultEligiblePrivileges());
    }

    private void recordChanges(Baseline before, Baseline after, UUID actor) {
        before.privileges().stream().filter(code -> !after.privileges().contains(code)).sorted().forEach(code ->
                audit.record("rbac_default_privileges", code, "DELETE", Map.of("privilege_code", code), null, actor));
        after.privileges().stream().filter(code -> !before.privileges().contains(code)).sorted().forEach(code ->
                audit.record("rbac_default_privileges", code, "INSERT", null, Map.of("privilege_code", code), actor));
        audit.record("rbac_default_policy", "1", "UPDATE", Map.of("revision", before.revision()),
                Map.of("revision", after.revision()), actor);
    }
}
