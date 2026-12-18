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
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import static com.finflow.core.exception.RbacProblemException.Code.*;

@Service
public class AccountApprovalService {
    private static final String APPROVAL_PRIVILEGE = "RBAC:ACCOUNT_APPROVAL_APPLY";
    private static final String REGISTRATION_READ = "ADMIN:REGISTRATION_READ";
    private static final String REGISTRATION_DECIDE = "ADMIN:REGISTRATION_DECIDE";
    private static final String END_USER = "END_USER";
    private static final String PENDING = "PENDING_APPROVAL";
    private static final String ACTIVE = "ACTIVE";

    public enum Result { ACTIVATED, ALREADY_ACTIVE }

    public interface RegistrationDecisionHandler<T> {
        /** Reads existing immutable evidence against the current locked account; never writes. */
        Optional<T> replay(RbacIdentityPort.Account target);

        /** Records new evidence in the caller's transaction. Baseline revision is null for rejection. */
        T record(RbacIdentityPort.Account transitioned, UUID actorId, Long baselineRevision);
    }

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
        UUID actorId = reviewerFor(targetAccountId);
        try {
            var baseline = access.lockBaseline();
            var accounts = identities.lockAccounts(List.of(actorId, targetAccountId));
            // Authority may have changed while waiting for the actor account lock.
            privileges.require(APPROVAL_PRIVILEGE);

            var target = requireTarget(accounts.get(targetAccountId));
            requireEndUser(target);
            if (ACTIVE.equals(target.status())) {
                return Result.ALREADY_ACTIVE;
            }
            requirePending(target);
            activateAndGrant(target, actorId, baseline, false);
            return Result.ACTIVATED;
        } catch (DataAccessException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }

    /** Runs evidence callbacks under the account locks, in the transaction that owns the decision. */
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + REGISTRATION_READ + "') and "
            + "@rbacPrivileges.allows(authentication, '" + REGISTRATION_DECIDE + "')")
    @Transactional
    public <T> T decidePendingRegistration(UUID targetAccountId, boolean approve, RegistrationDecisionHandler<T> handler) {
        UUID actorId = reviewerFor(targetAccountId);
        Objects.requireNonNull(handler);
        try {
            var baseline = approve ? access.lockBaseline() : null;
            var accounts = identities.lockAccounts(List.of(actorId, targetAccountId));
            privileges.require(REGISTRATION_READ);
            privileges.require(REGISTRATION_DECIDE);
            if (approve) {
                privileges.require(APPROVAL_PRIVILEGE);
            }

            var target = requireTarget(accounts.get(targetAccountId));
            var replay = handler.replay(target);
            if (replay.isPresent()) {
                return replay.get();
            }
            requireEndUser(target);
            requirePending(target);
            if (!access.listMemberGrants(targetAccountId).isEmpty()) {
                throw new RbacProblemException(RBAC_UNAVAILABLE);
            }

            var transitioned = approve
                    ? activateAndGrant(target, actorId, baseline, true)
                    : auditTransition(target, identities.reject(targetAccountId), actorId);
            return Objects.requireNonNull(handler.record(transitioned, actorId, baseline == null ? null : baseline.revision()));
        } catch (DataAccessException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }

    private UUID reviewerFor(UUID targetAccountId) {
        UUID actorId = privileges.actor().getUserId();
        if (targetAccountId == null) {
            throw new RbacProblemException(VALIDATION_FAILED);
        }
        if (actorId.equals(targetAccountId)) {
            throw new RbacProblemException(ACCESS_DENIED);
        }
        return actorId;
    }

    private static RbacIdentityPort.Account requireTarget(RbacIdentityPort.Account target) {
        if (target == null) {
            throw new RbacProblemException(RESOURCE_NOT_FOUND);
        }
        return target;
    }

    private static void requireEndUser(RbacIdentityPort.Account target) {
        if (!END_USER.equals(target.role())) {
            throw new RbacProblemException(RBAC_ROLE_CHANGED);
        }
    }

    private static void requirePending(RbacIdentityPort.Account target) {
        if (!PENDING.equals(target.status())) {
            throw new RbacProblemException(REQUEST_NO_LONGER_ELIGIBLE);
        }
    }

    private RbacIdentityPort.Account activateAndGrant(RbacIdentityPort.Account target, UUID actorId,
                                                       RbacAccessRepository.Baseline baseline, boolean requireExact) {
        if (!baseline.privileges().containsAll(RbacAccessRepository.requiredDefaultPrivileges())) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
        var activated = auditTransition(target, identities.activate(target.id()), actorId);
        var inserted = access.grantBaseline(target.id(), baseline);
        // The insert skips conflicts for legacy approvals, but a new decision must apply the entire baseline.
        if (requireExact && inserted.size() != baseline.privileges().size()) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
        for (var grant : inserted) {
            audit.record("rbac_member_grants", target.id() + "/" + grant.privilegeCode(), "INSERT", null,
                    Map.of("privilege_code", grant.privilegeCode(), "origin", grant.origin().name(),
                            "baseline_revision", grant.baselineRevision()), actorId);
        }
        return activated;
    }

    private RbacIdentityPort.Account auditTransition(RbacIdentityPort.Account target,
                                                      Optional<RbacIdentityPort.Account> updated, UUID actorId) {
        var transitioned = updated.orElseThrow(() -> new RbacProblemException(REQUEST_NO_LONGER_ELIGIBLE));
        audit.record("users", target.id().toString(), "UPDATE",
                Map.of("status", target.status()), Map.of("status", transitioned.status()), actorId);
        return transitioned;
    }
}
