package com.finflow.modules.auth.service;

import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.dto.response.AuthSuccessResponse;
import com.finflow.modules.auth.dto.response.UserProfileResponse;
import com.finflow.modules.auth.service.AuthenticationPolicyReader.EffectivePolicy;
import com.finflow.modules.auth.service.AuthenticationPolicyReader.TwoFactorPolicyMode;
import com.finflow.modules.foundation.entity.Role;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;

@Service
public class SignInSessionService {
    private final SessionService sessions;
    private final JwtTokenProvider tokens;
    private final IdObfuscationService ids;
    private final UserRepository users;
    private final AuthenticationPolicyReader policyReader;

    public SignInSessionService(SessionService sessions, JwtTokenProvider tokens, IdObfuscationService ids,
                                UserRepository users) {
        this(sessions, tokens, ids, users, () -> {
            long ms = tokens.getRefreshExpirationMs();
            Integer mins = (ms > 0 && ms % 60_000L == 0L && ms / 60_000L <= Integer.MAX_VALUE) ? (int) (ms / 60_000L) : null;
            return new EffectivePolicy(false, TwoFactorPolicyMode.OPTIONAL, mins, 1L, 0L);
        });
    }

    @Autowired
    public SignInSessionService(SessionService sessions, JwtTokenProvider tokens, IdObfuscationService ids,
                                UserRepository users, AuthenticationPolicyReader policyReader) {
        this.sessions = sessions;
        this.tokens = tokens;
        this.ids = ids;
        this.users = users;
        this.policyReader = policyReader;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    AuthSuccessResponse completeSignIn(User user, String ipAddress, String userAgent) {
        return completeSignIn(user, ipAddress, userAgent, false);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    AuthSuccessResponse completeSignIn(User user, String ipAddress, String userAgent, boolean mfaVerified) {
        EffectivePolicy policy = policyReader.readPolicy();
        List<String> roles = user.getRoles().stream().map(Role::getName).toList();
        var session = sessions.createConfiguredSession(user.getId(), user.getStatus(), roles, ipAddress, userAgent,
                user.getAuthGeneration(), mfaVerified, policy);
        String obfuscatedId = ids.obfuscate(user.getId(), session.sessionEncryptionKey());
        String accessToken = tokens.generateAccessToken(obfuscatedId, user.getEmail(), roles,
                session.sessionId(), session.expiresInSeconds() * 1000L);

        try (var ignored = MDC.putCloseable("actor", obfuscatedId)) {
            user.setFailedLoginAttempts(0);
            user.setLastLoginAt(Instant.now());
            // Flush while the unauthenticated request still has an obfuscated audit actor.
            users.saveAndFlush(user);
        }
        var profile = new UserProfileResponse(obfuscatedId, user.getEmail(), user.getFirstName(), user.getLastName(),
                user.getPhone(), roles, user.isTwoFactorEnabled());
        return new AuthSuccessResponse(accessToken, session.refreshToken(), session.expiresInSeconds(), profile);
    }
}
