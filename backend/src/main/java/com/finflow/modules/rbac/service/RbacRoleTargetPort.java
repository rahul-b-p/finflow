package com.finflow.modules.rbac.service;

import java.util.Optional;
import java.util.UUID;

/**
 * Exposes an RBAC-issued target reference for role assignment when the current actor and target are eligible.
 */
public interface RbacRoleTargetPort {

    Optional<String> issueTargetReferenceIfEligible(UUID targetAccountId);
}
