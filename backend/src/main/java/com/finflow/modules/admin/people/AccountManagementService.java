package com.finflow.modules.admin.people;

import com.finflow.core.audit.AuditAttribution;
import com.finflow.core.audit.EntityAuditService;
import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import com.finflow.modules.admin.generated.dto.AccountDetail;
import com.finflow.modules.admin.generated.dto.AccountDetail.ActionsEnum;
import com.finflow.modules.admin.generated.dto.AccountPage;
import com.finflow.modules.admin.generated.dto.AccountStatus;
import com.finflow.modules.admin.generated.dto.AccountSummary;
import com.finflow.modules.admin.generated.dto.DirectorySearch;
import com.finflow.modules.admin.generated.dto.DirectorySearch.ModeEnum;
import com.finflow.modules.admin.generated.dto.Role;
import com.finflow.modules.admin.security.AdminReferenceResolver;
import com.finflow.modules.admin.security.AdminReferenceResolver.Purpose;
import com.finflow.modules.admin.web.AdminProblemException;
import com.finflow.modules.admin.web.AdminProblemException.Code;
import com.finflow.modules.auth.service.AccountSessionControlPort;
import com.finflow.modules.foundation.service.AccountLifecyclePort;
import com.finflow.modules.foundation.service.AccountLifecyclePort.DirectoryPosition;
import com.finflow.modules.foundation.service.AccountLifecyclePort.LifecycleAction;
import com.finflow.modules.foundation.service.AccountLifecyclePort.LifecycleCallback;
import com.finflow.modules.foundation.service.AccountLifecyclePort.ManagedAccount;
import com.finflow.modules.foundation.service.AccountLifecyclePort.SearchMode;
import com.finflow.modules.foundation.service.AccountLifecyclePort.TransitionOutcome;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import com.finflow.modules.rbac.service.RbacRoleTargetPort;
import org.springframework.dao.DataAccessException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static com.finflow.modules.admin.web.AdminProblemException.Code.ACCESS_DENIED;
import static com.finflow.modules.admin.web.AdminProblemException.Code.ADMIN_UNAVAILABLE;
import static com.finflow.modules.admin.web.AdminProblemException.Code.CONFLICT;
import static com.finflow.modules.admin.web.AdminProblemException.Code.INVALID_CREDENTIALS;
import static com.finflow.modules.admin.web.AdminProblemException.Code.RESOURCE_NOT_FOUND;
import static com.finflow.modules.admin.web.AdminProblemException.Code.STALE_REVISION;
import static com.finflow.modules.admin.web.AdminProblemException.Code.VALIDATION_FAILED;

@Service
public class AccountManagementService {
    private static final String READ_PRIVILEGE = "ADMIN:ACCOUNT_READ";
    private static final String SUSPEND_PRIVILEGE = "ADMIN:ACCOUNT_SUSPEND";
    private static final String REINSTATE_PRIVILEGE = "ADMIN:ACCOUNT_REINSTATE";
    private static final String DELETE_PRIVILEGE = "ADMIN:ACCOUNT_DELETE";
    private static final String CAN_READ = "@rbacPrivileges.allows(authentication, '" + READ_PRIVILEGE + "')";
    private static final String CAN_SUSPEND = CAN_READ + " and @rbacPrivileges.allows(authentication, '" + SUSPEND_PRIVILEGE + "')";
    private static final String CAN_REINSTATE = CAN_READ + " and @rbacPrivileges.allows(authentication, '" + REINSTATE_PRIVILEGE + "')";
    private static final String CAN_DELETE = CAN_READ + " and @rbacPrivileges.allows(authentication, '" + DELETE_PRIVILEGE + "')";

    private final AccountLifecyclePort accounts;
    private final LifecycleActionRepository lifecycleActions;
    private final AdminReferenceResolver references;
    private final RbacPrivilegeEvaluator privileges;
    private final EntityAuditService audit;
    private final AuditAttribution attribution;
    private final AccountSessionControlPort sessionControl;
    private final RbacRoleTargetPort roleTargets;

    public AccountManagementService(AccountLifecyclePort accounts,
                                    LifecycleActionRepository lifecycleActions,
                                    AdminReferenceResolver references,
                                    RbacPrivilegeEvaluator privileges,
                                    EntityAuditService audit,
                                    AuditAttribution attribution,
                                    AccountSessionControlPort sessionControl,
                                    RbacRoleTargetPort roleTargets) {
        this.accounts = accounts;
        this.lifecycleActions = lifecycleActions;
        this.references = references;
        this.privileges = privileges;
        this.audit = audit;
        this.attribution = attribution;
        this.sessionControl = sessionControl;
        this.roleTargets = roleTargets;
    }

    @PreAuthorize(CAN_READ)
    public AccountPage search(DirectorySearch request) {
        if (request == null) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        ModeEnum mode = request.getMode();
        String rawTerm = request.getTerm();
        if ((mode == null) != (rawTerm == null)) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        String normalizedTerm = rawTerm == null ? null : rawTerm.trim();
        if (mode != null && (normalizedTerm == null || normalizedTerm.isEmpty())) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        int size = request.getSize() == null ? 25 : request.getSize();
        if (size < 1 || size > 100) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }

        byte[] fingerprint = directoryFingerprint(mode, normalizedTerm);
        DirectoryPosition after = null;
        if (request.getCursor() != null) {
            var anchor = references.decodeDirectoryCursor(request.getCursor(), fingerprint);
            after = new DirectoryPosition(anchor.createdAt(), anchor.id());
        }

        SearchMode searchMode = mode == null ? null : SearchMode.valueOf(mode.name());
        var result = accounts.searchDirectory(searchMode, normalizedTerm, after, size);
        List<AccountSummary> items = result.items().stream()
                .map(row -> new AccountSummary(
                        references.encode(row.id(), Purpose.ACCOUNT),
                        row.displayName(),
                        AccountStatus.valueOf(row.status())))
                .toList();
        AccountPage page = new AccountPage(items);
        result.nextCursor().ifPresent(pos ->
                page.setNextCursor(references.encodeDirectoryCursor(pos.id(), pos.createdAt(), fingerprint)));
        return page;
    }

    @PreAuthorize(CAN_READ)
    public AccountDetail detail(String accountRef) {
        UUID targetId = references.decode(accountRef, Purpose.ACCOUNT);
        ManagedAccount target = accounts.findManagedAccount(targetId)
                .filter(account -> !"DELETED".equals(account.status()))
                .orElseThrow(() -> new AdminProblemException(RESOURCE_NOT_FOUND));
        return toDetail(target);
    }

    @PreAuthorize(CAN_SUSPEND)
    @Transactional
    public AccountDetail suspend(String accountRef, String expectedRevision) {
        return toDetail(transition(accountRef, expectedRevision, LifecycleAction.SUSPEND, SUSPEND_PRIVILEGE));
    }

    @PreAuthorize(CAN_REINSTATE)
    @Transactional
    public AccountDetail reinstate(String accountRef, String expectedRevision) {
        return toDetail(transition(accountRef, expectedRevision, LifecycleAction.REINSTATE, REINSTATE_PRIVILEGE));
    }

    @PreAuthorize(CAN_DELETE)
    @Transactional
    public void delete(String accountRef, String expectedRevision, Boolean confirmed) {
        if (!Boolean.TRUE.equals(confirmed)) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        transition(accountRef, expectedRevision, LifecycleAction.DELETE, DELETE_PRIVILEGE);
    }

    private ManagedAccount transition(String accountRef, String expectedRevision, LifecycleAction action,
                                      String actionPrivilege) {
        if (expectedRevision == null || expectedRevision.isBlank()) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        UUID targetId = references.decode(accountRef, Purpose.ACCOUNT);
        UUID actorId = privileges.actor().getUserId();
        if (actorId.equals(targetId)) {
            throw new AdminProblemException(ACCESS_DENIED);
        }
        long revision = parseRevision(expectedRevision);

        AccountLifecyclePort.TransitionResult result;
        try {
            result = accounts.applyLifecycleTransition(actorId, targetId, action, revision, new LifecycleCallback() {
                @Override
                public void authorizeUnderLock() {
                    privileges.require(READ_PRIVILEGE);
                    privileges.require(actionPrivilege);
                }

                @Override
                public void recordAuditAndEvidence(ManagedAccount previous, ManagedAccount updated, UUID actor) {
                    audit.appendRevision(RevisionTarget.USERS, previous.id().toString(), "UPDATE",
                            Map.of("status", Map.of("old", previous.status(), "new", updated.status())), actor);
                    var actionRecord = lifecycleActions.insert(previous.id(), actor, action,
                            previous.status(), updated.status(), updated.managementRevision());
                    audit.appendRevision(RevisionTarget.LIFECYCLE_ACTIONS, actionRecord.id().toString(), "INSERT",
                            actionRecord.auditDiff(attribution.protectedActor(previous.id())), actor);
                }
            });
        } catch (DataAccessException | IllegalStateException unavailable) {
            throw new AdminProblemException(ADMIN_UNAVAILABLE);
        }

        Code failureCode = switch (result.outcome()) {
            case APPLIED, NO_OP -> null;
            case NOT_FOUND -> RESOURCE_NOT_FOUND;
            case ACCESS_DENIED -> ACCESS_DENIED;
            case INVALID_CREDENTIALS -> INVALID_CREDENTIALS;
            case STALE_REVISION -> STALE_REVISION;
            case CONFLICT -> CONFLICT;
        };
        if (failureCode != null) {
            throw new AdminProblemException(failureCode);
        }
        if (result.outcome() == TransitionOutcome.APPLIED
                && result.current().authGeneration() > result.previous().authGeneration()) {
            long minGeneration = result.current().authGeneration();
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    sessionControl.cleanupStaleCredentialsBestEffort(targetId, minGeneration);
                }
            });
        }
        return result.current();
    }

    private AccountDetail toDetail(ManagedAccount target) {
        if (target.role() == null) {
            throw new AdminProblemException(ADMIN_UNAVAILABLE);
        }
        UUID actorId = privileges.actor().getUserId();
        ManagedAccount actor = accounts.findManagedAccount(actorId)
                .filter(a -> "ACTIVE".equals(a.status()))
                .orElseThrow(() -> new AdminProblemException(INVALID_CREDENTIALS));
        Set<String> effective = privileges.effective(SecurityContextHolder.getContext().getAuthentication());

        List<ActionsEnum> actions = new ArrayList<>();
        boolean self = actorId.equals(target.id());
        boolean adminTarget = "ADMIN".equals(target.role()) || "SUPER_ADMIN".equals(target.role());
        boolean allowedTarget = !self && (!adminTarget || "SUPER_ADMIN".equals(actor.role()));
        if (allowedTarget) {
            boolean lastActiveSuperAdmin = "ACTIVE".equals(target.status()) && "SUPER_ADMIN".equals(target.role())
                    && accounts.countActiveSuperAdmins() <= 1;
            if ("ACTIVE".equals(target.status())) {
                if (effective.contains(SUSPEND_PRIVILEGE) && !lastActiveSuperAdmin) {
                    actions.add(ActionsEnum.SUSPEND);
                }
                if (effective.contains(DELETE_PRIVILEGE) && !lastActiveSuperAdmin) {
                    actions.add(ActionsEnum.DELETE);
                }
            } else if ("SUSPENDED".equals(target.status())) {
                if (effective.contains(REINSTATE_PRIVILEGE)) {
                    actions.add(ActionsEnum.REINSTATE);
                }
                if (effective.contains(DELETE_PRIVILEGE)) {
                    actions.add(ActionsEnum.DELETE);
                }
            }
        }
        String roleTargetRef = !self && "ACTIVE".equals(target.status())
                ? roleTargets.issueTargetReferenceIfEligible(target.id()).orElse(null)
                : null;
        if (roleTargetRef != null) {
            actions.add(ActionsEnum.EDIT_ROLE);
        }
        AccountDetail detail = new AccountDetail(
                references.encode(target.id(), Purpose.ACCOUNT),
                target.displayName(),
                AccountStatus.valueOf(target.status()),
                Role.valueOf(target.role()),
                Long.toString(target.managementRevision()),
                actions);
        detail.setRoleTargetRef(roleTargetRef);
        return detail;
    }

    private static long parseRevision(String value) {
        try {
            long parsed = Long.parseLong(value.trim());
            if (parsed < 1) {
                throw new AdminProblemException(STALE_REVISION);
            }
            return parsed;
        } catch (NumberFormatException ex) {
            throw new AdminProblemException(STALE_REVISION);
        }
    }

    private static byte[] directoryFingerprint(ModeEnum mode, String normalizedTerm) {
        String canonical = (mode == null ? "" : mode.name()) + "\0"
                + (normalizedTerm == null ? "" : normalizedTerm.toLowerCase(Locale.ROOT));
        try {
            return MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
