package com.finflow.modules.auth.service;

import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

import java.util.UUID;

/**
 * Auth-owned boundary for post-commit best-effort credential cleanup after lifecycle generation advances.
 */
@Service
public class AccountSessionControlPort {
    private final SessionService sessions;
    private final MfaChallengeStore challenges;

    public AccountSessionControlPort(SessionService sessions, MfaChallengeStore challenges) {
        this.sessions = sessions;
        this.challenges = challenges;
    }

    public void cleanupStaleCredentialsBestEffort(UUID accountId, long currentAuthGeneration) {
        if (accountId == null) {
            return;
        }
        try {
            sessions.revokeStaleSessions(accountId, currentAuthGeneration);
            challenges.invalidate(accountId);
        } catch (DataAccessException | IllegalStateException ignored) {
            // PostgreSQL has already committed the status and auth_generation; admission and exchange fail closed.
        }
    }
}
