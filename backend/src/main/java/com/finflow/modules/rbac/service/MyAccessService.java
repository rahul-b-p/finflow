package com.finflow.modules.rbac.service;

import com.finflow.core.exception.RbacProblemException;
import com.finflow.modules.rbac.generated.dto.EffectiveAccess;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

import java.util.TreeSet;

import static com.finflow.core.exception.RbacProblemException.Code.ACCESS_DENIED;

@Service
public class MyAccessService {
    public static final String SELF_READ = "RBAC:SELF_READ";

    private final RbacPrivilegeEvaluator privileges;

    public MyAccessService(RbacPrivilegeEvaluator privileges) {
        this.privileges = privileges;
    }

    public EffectiveAccess read(Authentication authentication) {
        var current = privileges.effective(authentication);
        // Validate the same snapshot that is returned, in case access changed since the perimeter check.
        if (!current.contains(SELF_READ)) {
            throw new RbacProblemException(ACCESS_DENIED);
        }
        return new EffectiveAccess(new TreeSet<>(current));
    }
}
