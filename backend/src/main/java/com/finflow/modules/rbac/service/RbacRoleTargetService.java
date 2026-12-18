package com.finflow.modules.rbac.service;

import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.foundation.service.RbacIdentityPort.Account;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import com.finflow.modules.rbac.security.RbacReferenceResolver;
import com.finflow.modules.rbac.security.RbacReferenceResolver.Purpose;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Service
public class RbacRoleTargetService implements RbacRoleTargetPort {
    private static final String SUPER_ADMIN_ASSIGN = "RBAC:SUPER_ADMIN_ASSIGN";
    private static final String ACTIVE = "ACTIVE";
    private static final String SUPER_ADMIN = "SUPER_ADMIN";

    private final RbacPrivilegeEvaluator privileges;
    private final RbacIdentityPort identities;
    private final RbacReferenceResolver references;

    public RbacRoleTargetService(RbacPrivilegeEvaluator privileges,
                                 RbacIdentityPort identities,
                                 RbacReferenceResolver references) {
        this.privileges = privileges;
        this.identities = identities;
        this.references = references;
    }

    @Override
    public Optional<String> issueTargetReferenceIfEligible(UUID targetAccountId) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || targetAccountId == null) {
            return Optional.empty();
        }
        Set<String> effective = privileges.effective(authentication);
        if (!effective.contains(RoleAssignmentService.ROLE_WRITE)) {
            return Optional.empty();
        }
        UUID actorId = privileges.actor().getUserId();
        if (actorId.equals(targetAccountId)) {
            return Optional.empty();
        }
        Account actor = identities.find(actorId).orElse(null);
        Account target = identities.find(targetAccountId).orElse(null);
        if (actor == null || !ACTIVE.equals(actor.status())
                || target == null || !ACTIVE.equals(target.status()) || target.role() == null) {
            return Optional.empty();
        }
        if (SUPER_ADMIN.equals(target.role()) && !(SUPER_ADMIN.equals(actor.role())
                && effective.contains(SUPER_ADMIN_ASSIGN))) {
            return Optional.empty();
        }
        return Optional.of(references.encode(targetAccountId, Purpose.ACCOUNT));
    }
}
