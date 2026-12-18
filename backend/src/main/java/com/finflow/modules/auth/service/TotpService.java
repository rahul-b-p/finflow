package com.finflow.modules.auth.service;

import com.finflow.core.crypto.TotpUtils;
import com.finflow.core.exception.AccountNotActiveException;
import com.finflow.core.exception.BaseException;
import com.finflow.core.exception.InvalidMfaChallengeException;
import com.finflow.core.exception.InvalidOtpException;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.dto.response.AuthSuccessResponse;
import com.finflow.modules.auth.dto.response.MfaChallengeResponse;
import com.finflow.modules.auth.dto.response.MfaSetupResponse;
import com.finflow.modules.auth.entity.UserTotpCredential;
import com.finflow.modules.auth.repository.UserTotpCredentialRepository;
import com.finflow.modules.auth.service.AuthenticationPolicyReader.TwoFactorPolicyMode;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

@Service
public class TotpService {
    private final UserRepository users;
    private final UserTotpCredentialRepository credentials;
    private final TotpUtils totp;
    private final JwtTokenProvider tokens;
    private final MfaChallengeStore challenges;
    private final PasswordEncoder passwords;
    private final SignInSessionService signInSessions;
    private final AuthenticationPolicyReader policyReader;

    TotpService(UserRepository users, UserTotpCredentialRepository credentials, TotpUtils totp,
                JwtTokenProvider tokens, MfaChallengeStore challenges, PasswordEncoder passwords,
                SignInSessionService signInSessions) {
        this(users, credentials, totp, tokens, challenges, passwords, signInSessions,
                () -> new AuthenticationPolicyReader.EffectivePolicy(false, TwoFactorPolicyMode.OPTIONAL, null, 1L, 0L));
    }

    @Autowired
    TotpService(UserRepository users, UserTotpCredentialRepository credentials, TotpUtils totp,
                JwtTokenProvider tokens, MfaChallengeStore challenges, PasswordEncoder passwords,
                SignInSessionService signInSessions, AuthenticationPolicyReader policyReader) {
        this.users = users;
        this.credentials = credentials;
        this.totp = totp;
        this.tokens = tokens;
        this.challenges = challenges;
        this.passwords = passwords;
        this.signInSessions = signInSessions;
        this.policyReader = policyReader;
    }

    @Transactional
    public MfaSetupResponse generateSetupSecret(UUID userId) {
        User user = requireActiveUser(userId);
        if (user.isTwoFactorEnabled()) {
            throw new InvalidOtpException("MFA is already enabled");
        }
        var credential = credentials.findByUserId(userId).orElseGet(UserTotpCredential::new);
        if (credential.getConfirmedAt() != null) {
            throw new InvalidOtpException("MFA is already configured");
        }
        String secret = totp.generateSecret();
        credential.setUserId(userId);
        credential.setSecret(secret);
        credentials.save(credential);
        return new MfaSetupResponse(secret, totp.generateKeyUri(user.getEmail(), secret, "FinFlow"));
    }

    @Transactional
    public void confirmSetup(UUID userId, String code) {
        User user = requireActiveUser(userId);
        if (user.isTwoFactorEnabled()) {
            throw new InvalidOtpException("MFA is already enabled");
        }
        UserTotpCredential credential = credentials.findByUserId(userId)
                .orElseThrow(() -> new InvalidOtpException("Start MFA setup before confirming"));
        Instant now = Instant.now();
        if (credential.getConfirmedAt() != null || !totp.verifyCode(credential.getSecret(), code, now.getEpochSecond())) {
            throw new InvalidOtpException("Invalid or expired MFA code");
        }
        credential.setConfirmedAt(now);
        user.setTwoFactorEnabled(true);
    }

    MfaChallengeResponse issueChallenge(UUID userId, long authGeneration) {
        UUID challengeId = UUID.randomUUID();
        String token = tokens.generateMfaChallengeToken(challengeId);
        challenges.issue(userId, challengeId, authGeneration);
        return new MfaChallengeResponse(token, JwtTokenProvider.MFA_CHALLENGE_SECONDS);
    }

    @Transactional
    public AuthSuccessResponse verifyChallenge(String mfaToken, String code, String ipAddress, String userAgent) {
        UUID challengeId = tokens.getMfaChallengeId(mfaToken);
        var challenge = challenges.resolveAccount(challengeId);
        UUID userId = challenge.userId();
        User user = users.findByIdForUpdate(userId)
                .filter(candidate -> "ACTIVE".equalsIgnoreCase(candidate.getStatus())
                        && candidate.isTwoFactorEnabled()
                        && candidate.getAuthGeneration() == challenge.authGeneration())
                .orElseThrow(InvalidMfaChallengeException::new);
        UserTotpCredential credential = credentials.findByUserIdAndConfirmedAtIsNotNull(userId)
                .orElseThrow(InvalidMfaChallengeException::new);
        var steps = totp.matchingSteps(credential.getSecret(), code, Instant.now().getEpochSecond());
        challenges.verify(userId, challengeId, steps);
        return signInSessions.completeSignIn(user, ipAddress, userAgent, true);
    }

    @Transactional
    public void disableMfa(UUID userId, String password, String code) {
        if (policyReader.readPolicy().twoFactorMode() == TwoFactorPolicyMode.REQUIRED) {
            throw new BaseException("Two-factor authentication cannot be disabled while required by policy.",
                    HttpStatus.FORBIDDEN, "MFA_REQUIRED_BY_POLICY") {};
        }
        User user = requireActiveUser(userId);
        if (!user.isTwoFactorEnabled() || user.getPasswordHash() == null
                || !passwords.matches(password, user.getPasswordHash())) {
            throw new InvalidOtpException("Incorrect password or MFA code");
        }
        UserTotpCredential credential = credentials.findByUserIdAndConfirmedAtIsNotNull(userId)
                .orElseThrow(() -> new InvalidOtpException("Incorrect password or MFA code"));
        if (!totp.verifyCode(credential.getSecret(), code)) {
            throw new InvalidOtpException("Incorrect password or MFA code");
        }
        challenges.invalidate(userId);
        user.setTwoFactorEnabled(false);
        credentials.delete(credential);
    }

    private User requireActiveUser(UUID userId) {
        return users.findByIdForUpdate(userId)
                .filter(user -> "ACTIVE".equalsIgnoreCase(user.getStatus()))
                .orElseThrow(() -> new AccountNotActiveException("INACTIVE", "Account is not in active status"));
    }
}
