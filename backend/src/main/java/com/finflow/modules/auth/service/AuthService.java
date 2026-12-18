package com.finflow.modules.auth.service;

import com.finflow.core.exception.AccountNotActiveException;
import com.finflow.core.exception.EmailAlreadyExistsException;
import com.finflow.core.exception.InvalidCredentialsException;
import com.finflow.modules.auth.dto.request.LoginRequest;
import com.finflow.modules.auth.dto.request.RegistrationRequest;
import com.finflow.modules.auth.dto.response.LoginResponse;
import com.finflow.modules.auth.dto.response.RegistrationResponse;
import com.finflow.modules.auth.service.AuthenticationPolicyReader.TwoFactorPolicyMode;
import com.finflow.modules.foundation.entity.Role;
import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.RoleRepository;
import com.finflow.modules.foundation.repository.UserRepository;
import com.finflow.modules.foundation.service.EmailLookupKey;
import jakarta.persistence.EntityManager;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Service orchestrating authentication, registration, and credentials management.
 */
@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final String DEFAULT_ROLE = "END_USER";
    private static final String PENDING_APPROVAL_STATUS = "PENDING_APPROVAL";

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final TotpService totpService;
    private final SignInSessionService signInSessions;
    private final EntityManager entityManager;
    private final AuthenticationPolicyReader policyReader;
    private final RequiredEnrollmentService requiredEnrollment;

    public AuthService(UserRepository userRepository,
                       RoleRepository roleRepository,
                       PasswordEncoder passwordEncoder,
                       TotpService totpService,
                       SignInSessionService signInSessions,
                       EntityManager entityManager) {
        this(userRepository, roleRepository, passwordEncoder, totpService, signInSessions, entityManager,
                () -> new AuthenticationPolicyReader.EffectivePolicy(false, TwoFactorPolicyMode.OPTIONAL, null, 1L, 0L),
                null);
    }

    @Autowired
    public AuthService(UserRepository userRepository,
                       RoleRepository roleRepository,
                       PasswordEncoder passwordEncoder,
                       TotpService totpService,
                       SignInSessionService signInSessions,
                       EntityManager entityManager,
                       AuthenticationPolicyReader policyReader,
                       RequiredEnrollmentService requiredEnrollment) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.totpService = totpService;
        this.signInSessions = signInSessions;
        this.entityManager = entityManager;
        this.policyReader = policyReader;
        this.requiredEnrollment = requiredEnrollment;
    }

    /**
     * Self-registers a new end-user. Holds account in PENDING_APPROVAL status.
     * Complies with Constitution: passwords hashed with BCrypt (factor 12), PII encrypted.
     */
    @Transactional
    public RegistrationResponse registerUser(RegistrationRequest request) {
        String normalizedEmail = EmailLookupKey.normalize(request.getEmail());

        if (userRepository.findUserByEmail(normalizedEmail).isPresent()) {
            log.warn("Registration rejected: email already registered");
            throw new EmailAlreadyExistsException("An account with this email address already exists");
        }

        Role role = roleRepository.findByName(DEFAULT_ROLE)
                .orElseGet(() -> roleRepository.save(new Role(DEFAULT_ROLE, "Standard End User")));

        User user = new User();
        user.setEmail(normalizedEmail);
        user.setPasswordHash(passwordEncoder.encode(request.getPassword()));
        user.setFirstName(request.getFirstName().trim());
        user.setLastName(request.getLastName().trim());
        if (request.getPhone() != null && !request.getPhone().isBlank()) {
            user.setPhone(request.getPhone().trim());
        }
        user.setStatus(PENDING_APPROVAL_STATUS);
        user.setMustChangePassword(false);
        user.setTwoFactorEnabled(false);
        user.setFailedLoginAttempts(0);
        user.getRoles().add(role);

        try {
            userRepository.save(user);
            userRepository.flush();
        } catch (DataIntegrityViolationException duplicate) {
            throw new EmailAlreadyExistsException("An account with this email address already exists");
        }
        log.info("Successfully registered user in status {}", PENDING_APPROVAL_STATUS);

        return new RegistrationResponse(PENDING_APPROVAL_STATUS, "Your account has been registered and is pending administrator review.");
    }

    @Transactional
    public LoginResponse login(LoginRequest request, String ipAddress, String userAgent) {
        String normalizedEmail = EmailLookupKey.normalize(request.getEmail());
        User user = userRepository.findUserByEmail(normalizedEmail)
                .flatMap(candidate -> userRepository.findByIdForUpdate(candidate.getId()))
                .orElseThrow(InvalidCredentialsException::new);
        // The email lookup may have cached the account before we acquired the row lock.
        entityManager.refresh(user);
        if (user.getPasswordHash() == null || !passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            if (!"DELETED".equalsIgnoreCase(user.getStatus())) {
                user.setFailedLoginAttempts(user.getFailedLoginAttempts() + 1);
                userRepository.save(user);
            }
            throw new InvalidCredentialsException();
        }
        return authenticateAfterPrimaryProof(user, ipAddress, userAgent);
    }

    /** Shared password/federated sign-in gate. The caller must verify primary proof and lock the account row. */
    @Transactional(propagation = Propagation.MANDATORY)
    public LoginResponse authenticateAfterPrimaryProof(User user, String ipAddress, String userAgent) {
        String status = user.getStatus();
        if ("PENDING_APPROVAL".equalsIgnoreCase(status)) {
            throw new AccountNotActiveException("PENDING_APPROVAL",
                    "Account is in PENDING_APPROVAL status. Administrator approval is required before login.");
        }
        if ("SUSPENDED".equalsIgnoreCase(status)) {
            throw new AccountNotActiveException("SUSPENDED", "Account has been suspended. Please contact support.");
        }
        if ("REJECTED".equalsIgnoreCase(status)) {
            throw new AccountNotActiveException("REJECTED", "Account registration has been rejected.");
        }
        if (!"ACTIVE".equalsIgnoreCase(status)) {
            throw new AccountNotActiveException(status, "Account is not in active status.");
        }
        if (user.isTwoFactorEnabled()) {
            return totpService.issueChallenge(user.getId(), user.getAuthGeneration());
        }
        if (policyReader.readPolicy().twoFactorMode() == TwoFactorPolicyMode.REQUIRED && requiredEnrollment != null) {
            return requiredEnrollment.issueContinuation(user.getId(), user.getAuthGeneration());
        }
        return signInSessions.completeSignIn(user, ipAddress, userAgent, false);
    }
}
