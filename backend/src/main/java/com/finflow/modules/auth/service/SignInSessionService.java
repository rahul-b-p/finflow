package com.finflow.modules.auth.service;

import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.dto.response.AuthSuccessResponse;
import com.finflow.modules.auth.dto.response.UserProfileResponse;
import com.finflow.modules.foundation.entity.Role;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import org.slf4j.MDC;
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

    public SignInSessionService(SessionService sessions, JwtTokenProvider tokens, IdObfuscationService ids,
                                UserRepository users) {
        this.sessions = sessions;
        this.tokens = tokens;
        this.ids = ids;
        this.users = users;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    AuthSuccessResponse completeSignIn(User user, String ipAddress, String userAgent) {
        List<String> roles = user.getRoles().stream().map(Role::getName).toList();
        var session = sessions.createSession(user.getId(), user.getStatus(), roles, ipAddress, userAgent);
        String obfuscatedId = ids.obfuscate(user.getId(), session.sessionEncryptionKey());
        String accessToken = tokens.generateAccessToken(obfuscatedId, user.getEmail(), roles, session.sessionId());

        try (var ignored = MDC.putCloseable("actor", obfuscatedId)) {
            user.setFailedLoginAttempts(0);
            user.setLastLoginAt(Instant.now());
            // Flush while the unauthenticated request still has an obfuscated audit actor.
            users.saveAndFlush(user);
        }
        var profile = new UserProfileResponse(obfuscatedId, user.getEmail(), user.getFirstName(), user.getLastName(),
                user.getPhone(), roles, user.isTwoFactorEnabled());
        return new AuthSuccessResponse(accessToken, session.refreshToken(), (int) (tokens.getExpirationMs() / 1000), profile);
    }
}
