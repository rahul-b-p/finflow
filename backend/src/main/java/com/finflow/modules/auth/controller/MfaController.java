package com.finflow.modules.auth.controller;

import com.finflow.core.filter.CorrelationIdFilter;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.generated.api.MultiFactorAuthenticationApi;
import com.finflow.modules.auth.generated.dto.AuthSuccessResponse;
import com.finflow.modules.auth.generated.dto.DisableMfaRequest;
import com.finflow.modules.auth.generated.dto.MessageResponse;
import com.finflow.modules.auth.generated.dto.MfaCodeRequest;
import com.finflow.modules.auth.generated.dto.MfaSetupResponse;
import com.finflow.modules.auth.generated.dto.MfaVerificationRequest;
import com.finflow.modules.auth.generated.dto.RequiredEnrollmentConfirmation;
import com.finflow.modules.auth.generated.dto.RequiredEnrollmentDetails;
import com.finflow.modules.auth.generated.dto.RequiredEnrollmentSetup;
import com.finflow.modules.auth.generated.dto.UserProfileResponse;
import com.finflow.modules.auth.service.RequiredEnrollmentService;
import com.finflow.modules.auth.service.TotpService;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.MDC;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@RestController
public class MfaController implements MultiFactorAuthenticationApi {

    private final TotpService totp;
    private final RequiredEnrollmentService requiredEnrollment;

    public MfaController(TotpService totp, RequiredEnrollmentService requiredEnrollment) {
        this.totp = totp;
        this.requiredEnrollment = requiredEnrollment;
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'AUTH:MFA_SETUP')")
    public ResponseEntity<MfaSetupResponse> setupMfa() {
        UserPrincipal principal = currentPrincipal();
        var setup = totp.generateSetupSecret(principal.getUserId());
        return sensitive(new MfaSetupResponse(setup.getSecret(), setup.getQrCodeUri()));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'AUTH:MFA_CONFIRM')")
    public ResponseEntity<MessageResponse> confirmMfa(MfaCodeRequest mfaCodeRequest) {
        UserPrincipal principal = currentPrincipal();
        totp.confirmSetup(principal.getUserId(), mfaCodeRequest.getCode());
        return ResponseEntity.ok(new MessageResponse("MFA enabled"));
    }

    @Override
    @PreAuthorize("@jwtTokenProvider.hasMfaChallengePrivilege(#mfaVerificationRequest.mfaToken, 'AUTH:MFA_VERIFY')")
    public ResponseEntity<AuthSuccessResponse> verifyMfaChallenge(MfaVerificationRequest mfaVerificationRequest) {
        var result = totp.verifyChallenge(
                mfaVerificationRequest.getMfaToken(),
                mfaVerificationRequest.getCode(),
                clientIp(),
                userAgent());
        return sensitive(toGeneratedAuthSuccess(result));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'AUTH:MFA_DISABLE')")
    public ResponseEntity<MessageResponse> disableMfa(DisableMfaRequest disableMfaRequest) {
        UserPrincipal principal = currentPrincipal();
        totp.disableMfa(principal.getUserId(), disableMfaRequest.getPassword(), disableMfaRequest.getCode());
        return ResponseEntity.ok(new MessageResponse("MFA disabled"));
    }

    @Override
    @PreAuthorize("@jwtTokenProvider.hasMfaEnrollmentPrivilege(#requiredEnrollmentSetup.enrollmentToken, '" + JwtTokenProvider.MFA_ENROLLMENT_SETUP + "')")
    public ResponseEntity<RequiredEnrollmentDetails> beginRequiredMfaEnrollment(RequiredEnrollmentSetup requiredEnrollmentSetup) {
        return sensitive(new RequiredEnrollmentDetails(
                requiredEnrollment.beginSetup(requiredEnrollmentSetup.getEnrollmentToken())));
    }

    @Override
    @PreAuthorize("@jwtTokenProvider.hasMfaEnrollmentPrivilege(#requiredEnrollmentConfirmation.enrollmentToken, '" + JwtTokenProvider.MFA_ENROLLMENT_CONFIRM + "')")
    public ResponseEntity<AuthSuccessResponse> completeRequiredMfaEnrollment(RequiredEnrollmentConfirmation requiredEnrollmentConfirmation) {
        var result = requiredEnrollment.confirmEnrollment(
                requiredEnrollmentConfirmation.getEnrollmentToken(),
                requiredEnrollmentConfirmation.getCode(),
                clientIp(),
                userAgent());
        return sensitive(toGeneratedAuthSuccess(result));
    }

    private static AuthSuccessResponse toGeneratedAuthSuccess(com.finflow.modules.auth.dto.response.AuthSuccessResponse src) {
        var p = src.getUser();
        UserProfileResponse profile = new UserProfileResponse(
                p.getId(), p.getEmail(), p.getFirstName(), p.getLastName(), p.getRoles());
        profile.setPhone(p.getPhone());
        profile.setTwoFactorEnabled(p.isTwoFactorEnabled());
        return new AuthSuccessResponse(
                AuthSuccessResponse.StatusEnum.AUTHENTICATED,
                src.getAccessToken(),
                src.getRefreshToken(),
                src.getTokenType(),
                src.getExpiresIn(),
                profile);
    }

    private static UserPrincipal currentPrincipal() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !(authentication.getPrincipal() instanceof UserPrincipal principal)) {
            throw new IllegalStateException("Authenticated principal required");
        }
        return principal;
    }

    private static String clientIp() {
        String ip = MDC.get(CorrelationIdFilter.MDC_CLIENT_IP_KEY);
        if (ip != null && !ip.isBlank()) {
            return ip;
        }
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            return attrs.getRequest().getRemoteAddr();
        }
        return "127.0.0.1";
    }

    private static String userAgent() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            String ua = attrs.getRequest().getHeader("User-Agent");
            if (ua != null && !ua.isBlank()) {
                return ua;
            }
        }
        return "Unknown";
    }

    private static <T> ResponseEntity<T> sensitive(T body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
