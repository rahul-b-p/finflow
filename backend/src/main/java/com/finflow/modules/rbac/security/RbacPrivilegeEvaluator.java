package com.finflow.modules.rbac.security;

import com.finflow.core.exception.RbacProblemException;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.service.SessionService;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import org.springframework.dao.DataAccessException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

import java.util.Set;

import static com.finflow.core.exception.RbacProblemException.Code.*;

@Component("rbacPrivileges")
public class RbacPrivilegeEvaluator {
    private final SessionService sessions;
    private final RbacIdentityPort identities;
    private final RbacAccessRepository access;

    public RbacPrivilegeEvaluator(SessionService sessions, RbacIdentityPort identities, RbacAccessRepository access) {
        this.sessions = sessions;
        this.identities = identities;
        this.access = access;
    }

    public boolean allows(Authentication authentication, String privilege) {
        return effective(authentication).contains(privilege);
    }

    public UserPrincipal actor() {
        return principal(SecurityContextHolder.getContext().getAuthentication());
    }

    public void require(String privilege) {
        if (!allows(SecurityContextHolder.getContext().getAuthentication(), privilege)) {
            throw new RbacProblemException(ACCESS_DENIED);
        }
    }

    public Set<String> effective(Authentication authentication) {
        var principal = principal(authentication);
        try {
            var activeSession = sessions.getReferenceSession(principal.getSessionId());
            if (activeSession.isEmpty() || !principal.getUserId().equals(activeSession.get().getUserId())) {
                throw new RbacProblemException(INVALID_CREDENTIALS);
            }
            var identity = identities.find(principal.getUserId());
            if (identity.isEmpty() || !"ACTIVE".equals(identity.get().status())) {
                throw new RbacProblemException(INVALID_CREDENTIALS);
            }
            var role = identity.get().role();
            return role == null ? Set.of() : access.effectivePrivileges(principal.getUserId(), role);
        } catch (DataAccessException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }

    private UserPrincipal principal(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()
                || !(authentication.getPrincipal() instanceof UserPrincipal principal)
                || principal.getSessionId() == null || principal.getSessionId().isBlank()) {
            throw new RbacProblemException(INVALID_CREDENTIALS);
        }
        return principal;
    }
}
