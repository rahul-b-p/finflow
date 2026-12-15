package com.finflow.modules.rbac.service;

import com.finflow.core.exception.RbacProblemException;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.rbac.audit.RbacAuditWriter;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import org.springframework.dao.DataAccessException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.finflow.core.exception.RbacProblemException.Code.*;

@Service
public class AccountApprovalService {
    private static final String APPROVAL_PRIVILEGE = "RBAC:ACCOUNT_APPROVAL_APPLY";
    private static final String END_USER = "END_USER";
    private static final String PENDING = "PENDING_APPROVAL";
    private static final String ACTIVE = "ACTIVE";

    public enum Result { ACTIVATED, ALREADY_ACTIVE }

    private final RbacPrivilegeEvaluator privileges;
    private final RbacIdentityPort identities;
    private final RbacAccessRepository access;
    private final RbacAuditWriter audit;

    public AccountApprovalService(RbacPrivilegeEvaluator privileges, RbacIdentityPort identities,
                                  RbacAccessRepository access, RbacAuditWriter audit) {
        this.privileges = privileges;
        this.identities = identities;
        this.access = access;
        this.audit = audit;
    }

    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + APPROVAL_PRIVILEGE + "')")
    @Transactional
    public Result approvePendingEndUser(UUID targetAccountId) {
        UUID actorId = privileges.actor().getUserId();
        if (targetAccountId == null) {
            throw new RbacProblemException(VALIDATION_FAILED);
        }
        if (actorId.equals(targetAccountId)) {
            throw new RbacProblemException(ACCESS_DENIED);
        }

        try {
            var baseline = access.lockBaseline();
            var accounts = identities.lockAccounts(List.of(actorId, targetAccountId));
            // Authority may have changed while waiting for the actor account lock.
            privileges.require(APPROVAL_PRIVILEGE);

            var target = accounts.get(targetAccountId);
            if (target == null) {
                throw new RbacProblemException(RESOURCE_NOT_FOUND);
            }
            if (!END_USER.equals(target.role())) {
                throw new RbacProblemException(RBAC_ROLE_CHANGED);
            }
            if (ACTIVE.equals(target.status())) {
                return Result.ALREADY_ACTIVE;
            }
            if (!PENDING.equals(target.status())) {
                throw new RbacProblemException(REQUEST_NO_LONGER_ELIGIBLE);
            }
            if (!baseline.privileges().containsAll(RbacAccessRepository.requiredDefaultPrivileges())) {
                throw new RbacProblemException(RBAC_UNAVAILABLE);
            }

            var activated = identities.activate(targetAccountId)
                    .orElseThrow(() -> new RbacProblemException(REQUEST_NO_LONGER_ELIGIBLE));
            audit.record("users", targetAccountId.toString(), "UPDATE",
                    Map.of("status", target.status()), Map.of("status", activated.status()), actorId);
            for (var grant : access.grantBaseline(targetAccountId, baseline)) {
                audit.record("rbac_member_grants", targetAccountId + "/" + grant.privilegeCode(), "INSERT", null,
                        Map.of("privilege_code", grant.privilegeCode(), "origin", grant.origin().name(),
                                "baseline_revision", grant.baselineRevision()), actorId);
            }
            return Result.ACTIVATED;
        } catch (DataAccessException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }
}
