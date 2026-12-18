package com.finflow.modules.foundation.service;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

public interface RbacIdentityPort {

    /** Role and assignment time are null for an account without an assignment. */
    record Account(UUID id, String status, String role, Instant assignedAt) {}

    record TargetPage(List<Account> items, boolean hasMore) {
        public TargetPage {
            items = List.copyOf(items);
        }
    }

    Optional<Account> find(UUID accountId);

    /** Locks existing accounts in database UUID order; missing accounts are absent from the result. */
    Map<UUID, Account> lockAccounts(Collection<UUID> accountIds);

    /** Changes a locked pending END_USER to ACTIVE. Empty means no change. */
    Optional<Account> activate(UUID accountId);

    /** Changes a locked pending END_USER to REJECTED. Empty means no change. */
    Optional<Account> reject(UUID accountId);

    /** Changes a locked active account's matching assignment; empty means no change. */
    Optional<Account> assign(UUID accountId, String expectedRole, String role);

    TargetPage listRoleTargets(UUID actorId, boolean includeSuperAdmins, int page, int size);

    long countActiveByRole(String role);

    /** Acquire in the command transaction before baseline/account locks and before checking the active-role count. */
    void lockSuperAdminMutationGuard();
}
