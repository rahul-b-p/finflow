package com.finflow.modules.auth.controller;

import com.finflow.core.exception.InvalidCredentialsException;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.dto.request.PasswordResetConfirmRequest;
import com.finflow.modules.auth.dto.request.PasswordResetRequest;
import com.finflow.modules.auth.dto.request.RefreshTokenRequest;
import com.finflow.modules.auth.dto.request.RegistrationRequest;
import com.finflow.modules.auth.dto.response.MessageResponse;
import com.finflow.modules.auth.dto.response.RegistrationResponse;
import com.finflow.modules.auth.dto.response.TokenResponse;
import com.finflow.modules.auth.service.AuthService;
import com.finflow.modules.auth.service.PasswordResetService;
import com.finflow.modules.auth.service.SessionService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST controller exposing authentication lifecycle and registration endpoints.
 */
@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication", description = "Endpoints for user authentication, registration, session, and 2FA")
public class AuthController {

    private final AuthService authService;
    private final SessionService sessions;
    private final PasswordResetService passwordResetService;

    public AuthController(AuthService authService, SessionService sessions, PasswordResetService passwordResetService) {
        this.authService = authService;
        this.sessions = sessions;
        this.passwordResetService = passwordResetService;
    }

    @PostMapping("/register")
    @Operation(summary = "Self-register a new user account", description = "Registers a new user into PENDING_APPROVAL status for administrative review.")
    public ResponseEntity<RegistrationResponse> register(@Valid @RequestBody RegistrationRequest request) {
        RegistrationResponse response = authService.registerUser(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    @Operation(summary = "User Login & Session Issuance", description = "Authenticates credentials and establishes session or issues MFA challenge.")
    public ResponseEntity<com.finflow.modules.auth.dto.response.LoginResponse> login(
            @Valid @RequestBody com.finflow.modules.auth.dto.request.LoginRequest request,
            jakarta.servlet.http.HttpServletRequest httpRequest) {
        String ip = httpRequest.getHeader("X-Forwarded-For");
        if (ip == null || ip.isBlank()) {
            ip = httpRequest.getRemoteAddr();
        }
        String userAgent = httpRequest.getHeader("User-Agent");
        if (userAgent == null) {
            userAgent = "Unknown";
        }

        com.finflow.modules.auth.dto.response.LoginResponse response = authService.login(request, ip, userAgent);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(response);
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate refresh credentials")
    public ResponseEntity<TokenResponse> refresh(@RequestBody RefreshTokenRequest request, HttpServletRequest httpRequest) {
        TokenResponse response = sessions.rotateRefreshToken(request.refreshToken(), httpRequest.getRemoteAddr(),
                httpRequest.getHeader("User-Agent"));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(response);
    }

    @PostMapping("/logout")
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'AUTH:LOGOUT')")
    @Operation(summary = "Revoke all sessions for the authenticated account")
    public ResponseEntity<MessageResponse> logout(@AuthenticationPrincipal UserPrincipal principal) {
        if (principal == null) {
            throw new InvalidCredentialsException("An active session is required");
        }
        sessions.logout(principal.getUserId(), principal.getSessionId());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new MessageResponse("All account sessions revoked successfully."));
    }

    @PostMapping("/password-reset/request")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Request password reset OTP", description = "Sends a 6-digit OTP to eligible ACTIVE accounts and always returns a uniform acknowledgment.")
    public ResponseEntity<MessageResponse> requestPasswordReset(@Valid @RequestBody PasswordResetRequest request) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(passwordResetService.requestReset(request.getEmail()));
    }

    @PostMapping("/password-reset/confirm")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Confirm password reset", description = "Validates the 6-digit OTP, updates password hash, and terminates all active user sessions.")
    public ResponseEntity<MessageResponse> confirmPasswordReset(@Valid @RequestBody PasswordResetConfirmRequest request) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(passwordResetService.confirmReset(request));
    }
}
