package com.finflow.modules.rbac.service;

import com.finflow.core.exception.RbacProblemException;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.foundation.service.RbacIdentityPort.Account;
import com.finflow.modules.foundation.service.RbacIdentityPort.TargetPage;
import com.finflow.modules.rbac.audit.RbacAuditWriter;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.persistence.RbacAccessRepository.MemberGrant;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import org.springframework.dao.DataAccessException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static com.finflow.core.exception.RbacProblemException.Code.*;

@Service
public class RoleAssignmentService {
    public static final String ROLE_WRITE = "RBAC:ROLE_WRITE";
    private static final String SUPER_ADMIN_ASSIGN = "RBAC:SUPER_ADMIN_ASSIGN";
    private static final String ACTIVE = "ACTIVE";
    private static final String END_USER = "END_USER";
    private static final String SUPER_ADMIN = "SUPER_ADMIN";
    private static final Set<String> ORDINARY_ROLES = Set.of(END_USER, "ADMIN");
    private static final Set<String> BUILTIN_ROLES = Set.of(END_USER, "ADMIN", SUPER_ADMIN);

    public record Targets(TargetPage page, Set<String> allowedRoles) {}

    private final RbacPrivilegeEvaluator privileges;
    private final RbacIdentityPort identities;
    private final RbacAccessRepository access;
    private final RbacAuditWriter audit;

    public RoleAssignmentService(RbacPrivilegeEvaluator privileges, RbacIdentityPort identities,
                                 RbacAccessRepository access, RbacAuditWriter audit) {
        this.privileges = privileges;
        this.identities = identities;
        this.access = access;
        this.audit = audit;
    }

    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + ROLE_WRITE + "')")
    public Targets targets(int page, int size) {
        if (page < 0 || size < 1 || size > 100) {
            throw new RbacProblemException(VALIDATION_FAILED);
        }
        UUID actorId = privileges.actor().getUserId();
        try {
            Account actor = identities.find(actorId).orElseThrow(() -> new RbacProblemException(INVALID_CREDENTIALS));
            Set<String> effective = effective();
            requireRoleWrite(effective);
            boolean elevated = canManageSuperAdmins(actor, effective);
            return new Targets(identities.listRoleTargets(actorId, elevated, page, size),
                    elevated ? BUILTIN_ROLES : ORDINARY_ROLES);
        } catch (DataAccessException | IllegalStateException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }

    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + ROLE_WRITE + "')")
    @Transactional
    public String assign(UUID targetId, String expectedRole, String destination) {
        if (targetId == null || expectedRole == null || destination == null
                || !BUILTIN_ROLES.contains(expectedRole) || !BUILTIN_ROLES.contains(destination)) {
            throw new RbacProblemException(VALIDATION_FAILED);
        }
        UUID actorId = privileges.actor().getUserId();
        if (actorId.equals(targetId)) {
            throw new RbacProblemException(ACCESS_DENIED);
        }
        try {
            // Lifecycle commands affecting the active Super Admin count must take the same identity-port guard.
            identities.lockSuperAdminMutationGuard();
            var baseline = END_USER.equals(destination) ? access.lockBaseline() : null;
            var accounts = identities.lockAccounts(List.of(actorId, targetId));
            Set<String> effective = effective();
            requireRoleWrite(effective);

            Account target = accounts.get(targetId);
            if (target == null || !ACTIVE.equals(target.status()) || target.role() == null) {
                throw new RbacProblemException(RESOURCE_NOT_FOUND);
            }
            if ((SUPER_ADMIN.equals(target.role()) || SUPER_ADMIN.equals(destination))
                    && !canManageSuperAdmins(accounts.get(actorId), effective)) {
                throw new RbacProblemException(ACCESS_DENIED);
            }
            if (!expectedRole.equals(target.role())) {
                throw new RbacProblemException(RBAC_ROLE_CHANGED);
            }
            if (destination.equals(target.role())) {
                return target.role();
            }
            if (SUPER_ADMIN.equals(target.role()) && identities.countActiveByRole(SUPER_ADMIN) <= 1) {
                throw new RbacProblemException(LAST_ACTIVE_SUPER_ADMIN);
            }
            if (baseline != null && !baseline.privileges().containsAll(RbacAccessRepository.requiredDefaultPrivileges())) {
                throw new RbacProblemException(RBAC_UNAVAILABLE);
            }

            Account updated = identities.assign(targetId, expectedRole, destination)
                    .orElseThrow(() -> new RbacProblemException(RBAC_ROLE_CHANGED));
            audit.record("user_roles", targetId.toString(), "UPDATE", Map.of("role_name", target.role()),
                    Map.of("role_name", updated.role()), actorId);
            if (END_USER.equals(target.role()) || baseline != null) {
                // A new member assignment starts only with the current baseline, even if stale rows exist.
                for (var grant : access.deleteMemberGrants(targetId)) {
                    audit.record("rbac_member_grants", grantKey(grant), "DELETE", grantState(grant), null, actorId);
                }
            }
            if (baseline != null) {
                for (var grant : access.grantBaseline(targetId, baseline)) {
                    audit.record("rbac_member_grants", grantKey(grant), "INSERT", null, grantState(grant), actorId);
                }
            }
            return updated.role();
        } catch (DataAccessException | IllegalStateException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }

    private Set<String> effective() {
        return privileges.effective(SecurityContextHolder.getContext().getAuthentication());
    }

    private static void requireRoleWrite(Set<String> effective) {
        if (!effective.contains(ROLE_WRITE)) {
            throw new RbacProblemException(ACCESS_DENIED);
        }
    }

    private static boolean canManageSuperAdmins(Account actor, Set<String> effective) {
        return actor != null && ACTIVE.equals(actor.status()) && SUPER_ADMIN.equals(actor.role())
                && effective.contains(SUPER_ADMIN_ASSIGN);
    }

    private static String grantKey(MemberGrant grant) {
        return grant.accountId() + "/" + grant.privilegeCode();
    }

    private static Map<String, Object> grantState(MemberGrant grant) {
        Map<String, Object> state = new LinkedHashMap<>();
        state.put("privilege_code", grant.privilegeCode());
        state.put("origin", grant.origin().name());
        if (grant.baselineRevision() != null) {
            state.put("baseline_revision", grant.baselineRevision());
        }
        return state;
    }
}
