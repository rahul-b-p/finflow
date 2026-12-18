package com.finflow.modules.foundation.service;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Foundation boundary for managed account directory search, inspection, and lifecycle mutations.
 */
public interface AccountLifecyclePort {

    enum SearchMode {
        DISPLAY_NAME,
        REGISTERED_EMAIL
    }

    enum LifecycleAction {
        SUSPEND,
        REINSTATE,
        DELETE
    }

    enum TransitionOutcome {
        APPLIED,
        NO_OP,
        NOT_FOUND,
        ACCESS_DENIED,
        INVALID_CREDENTIALS,
        STALE_REVISION,
        CONFLICT
    }

    record DirectoryPosition(OffsetDateTime createdAt, UUID id) {}

    record ManagedAccountSummary(UUID id, String displayName, String status, OffsetDateTime createdAt) {}

    record DirectoryPage(List<ManagedAccountSummary> items, Optional<DirectoryPosition> nextCursor) {
        public DirectoryPage {
            items = List.copyOf(items);
        }
    }

    record ManagedAccount(UUID id, String displayName, String status, String role,
                          long managementRevision, long authGeneration) {}

    record TransitionResult(TransitionOutcome outcome, ManagedAccount previous, ManagedAccount current) {}

    interface LifecycleCallback {
        void authorizeUnderLock();

        void recordAuditAndEvidence(ManagedAccount previous, ManagedAccount updated, UUID actorId);
    }

    DirectoryPage searchDirectory(SearchMode mode, String term, DirectoryPosition after, int size);

    Optional<ManagedAccount> findManagedAccount(UUID accountId);

    long countActiveSuperAdmins();

    TransitionResult applyLifecycleTransition(UUID actorId, UUID targetId, LifecycleAction action,
                                              long expectedRevision, LifecycleCallback callback);
}
