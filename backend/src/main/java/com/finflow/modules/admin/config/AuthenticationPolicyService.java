package com.finflow.modules.admin.config;

import com.finflow.core.audit.EntityAuditService;
import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import com.finflow.modules.admin.generated.dto.AuthenticationPolicy;
import com.finflow.modules.admin.generated.dto.AuthenticationPolicy.SourceEnum;
import com.finflow.modules.admin.generated.dto.SavePolicy;
import com.finflow.modules.admin.generated.dto.TwoFactorMode;
import com.finflow.modules.admin.web.AdminProblemException;
import com.finflow.modules.auth.service.AuthenticationPolicyReader.EffectivePolicy;
import com.finflow.modules.auth.service.AuthenticationPolicyReader.TwoFactorPolicyMode;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import org.springframework.dao.DataAccessException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static com.finflow.modules.admin.web.AdminProblemException.Code.ADMIN_UNAVAILABLE;
import static com.finflow.modules.admin.web.AdminProblemException.Code.STALE_REVISION;
import static com.finflow.modules.admin.web.AdminProblemException.Code.VALIDATION_FAILED;

@Service
public class AuthenticationPolicyService {

    public static final String READ_PRIVILEGE = "ADMIN:CONFIG_READ";
    public static final String WRITE_PRIVILEGE = "ADMIN:CONFIG_WRITE";
    private static final String CAN_READ = "@rbacPrivileges.allows(authentication, '" + READ_PRIVILEGE + "')";
    private static final String CAN_WRITE = CAN_READ + " and @rbacPrivileges.allows(authentication, '" + WRITE_PRIVILEGE + "')";
    private static final int MIN_LIFETIME_MINUTES = 1;
    private static final int MAX_LIFETIME_MINUTES = 1440;

    private final AuthenticationPolicyStore store;
    private final EntityAuditService audit;
    private final RbacPrivilegeEvaluator privileges;

    public AuthenticationPolicyService(AuthenticationPolicyStore store,
                                       EntityAuditService audit,
                                       RbacPrivilegeEvaluator privileges) {
        this.store = store;
        this.audit = audit;
        this.privileges = privileges;
    }

    @PreAuthorize(CAN_READ)
    @Transactional(readOnly = true)
    public AuthenticationPolicy getCurrentPolicy() {
        try {
            return toDto(store.readPolicy());
        } catch (IllegalStateException ex) {
            throw new AdminProblemException(ADMIN_UNAVAILABLE);
        }
    }

    @PreAuthorize(CAN_WRITE)
    @Transactional
    public AuthenticationPolicy savePolicy(SavePolicy request) {
        if (request == null || request.getExpectedRevision() == null || request.getExpectedRevision().isBlank()
                || request.getSessionLifetimeMinutes() == null || request.getTwoFactorMode() == null) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        int minutes = request.getSessionLifetimeMinutes();
        if (minutes < MIN_LIFETIME_MINUTES || minutes > MAX_LIFETIME_MINUTES) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        TwoFactorPolicyMode requestedMode = TwoFactorPolicyMode.valueOf(request.getTwoFactorMode().getValue());
        long expectedRevision = parseRevision(request.getExpectedRevision());
        UUID actorId = privileges.actor().getUserId();

        try {
            Optional<AuthenticationPolicyStore.SavedRow> existingOpt = store.lockExisting();
            if (existingOpt.isEmpty()) {
                if (expectedRevision != 0L) {
                    throw new AdminProblemException(STALE_REVISION);
                }
                long nextGen = requestedMode == TwoFactorPolicyMode.REQUIRED ? 2L : 1L;
                if (store.insertInitial(minutes, requestedMode, nextGen, actorId) != 1) {
                    throw new AdminProblemException(STALE_REVISION);
                }
                Map<String, Object> after = new LinkedHashMap<>();
                after.put("session_lifetime_minutes", minutes);
                after.put("two_factor_mode", requestedMode.name());
                after.put("enforcement_generation", nextGen);
                after.put("revision", 1L);
                audit.appendRevision(RevisionTarget.AUTHENTICATION_POLICY, "1", "INSERT", Map.of("after", after), actorId);
                return toDto(new EffectivePolicy(true, requestedMode, minutes, nextGen, 1L));
            }

            AuthenticationPolicyStore.SavedRow current = existingOpt.get();
            if (current.revision() != expectedRevision) {
                throw new AdminProblemException(STALE_REVISION);
            }
            if (current.sessionLifetimeMinutes() == minutes && current.twoFactorMode() == requestedMode) {
                return toDto(new EffectivePolicy(true, current.twoFactorMode(),
                        current.sessionLifetimeMinutes(), current.enforcementGeneration(), current.revision()));
            }

            long nextGen = (current.twoFactorMode() != TwoFactorPolicyMode.REQUIRED && requestedMode == TwoFactorPolicyMode.REQUIRED)
                    ? current.enforcementGeneration() + 1L
                    : current.enforcementGeneration();
            long nextRev = current.revision() + 1L;
            if (store.updatePolicy(minutes, requestedMode, nextGen, nextRev, actorId, expectedRevision) != 1) {
                throw new AdminProblemException(STALE_REVISION);
            }

            Map<String, Object> before = new LinkedHashMap<>();
            Map<String, Object> after = new LinkedHashMap<>();
            if (current.sessionLifetimeMinutes() != minutes) {
                before.put("session_lifetime_minutes", current.sessionLifetimeMinutes());
                after.put("session_lifetime_minutes", minutes);
            }
            if (current.twoFactorMode() != requestedMode) {
                before.put("two_factor_mode", current.twoFactorMode().name());
                after.put("two_factor_mode", requestedMode.name());
            }
            if (current.enforcementGeneration() != nextGen) {
                before.put("enforcement_generation", current.enforcementGeneration());
                after.put("enforcement_generation", nextGen);
            }
            before.put("revision", current.revision());
            after.put("revision", nextRev);
            audit.appendRevision(RevisionTarget.AUTHENTICATION_POLICY, "1", "UPDATE",
                    Map.of("before", before, "after", after), actorId);
            return toDto(new EffectivePolicy(true, requestedMode, minutes, nextGen, nextRev));
        } catch (AdminProblemException ex) {
            throw ex;
        } catch (DataAccessException | IllegalStateException ex) {
            throw new AdminProblemException(ADMIN_UNAVAILABLE);
        }
    }

    private static AuthenticationPolicy toDto(EffectivePolicy policy) {
        AuthenticationPolicy dto = new AuthenticationPolicy(
                policy.saved() ? SourceEnum.SAVED : SourceEnum.DEPLOYED_DEFAULT,
                Long.toString(policy.revision()),
                TwoFactorMode.fromValue(policy.twoFactorMode().name()));
        dto.setSessionLifetimeMinutes(policy.sessionLifetimeMinutes());
        return dto;
    }

    private static long parseRevision(String value) {
        try {
            long parsed = Long.parseLong(value.trim());
            if (parsed < 0) {
                throw new AdminProblemException(STALE_REVISION);
            }
            return parsed;
        } catch (NumberFormatException ex) {
            throw new AdminProblemException(STALE_REVISION);
        }
    }
}
