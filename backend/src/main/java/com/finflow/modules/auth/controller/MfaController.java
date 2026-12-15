package com.finflow.modules.auth.controller;

import com.finflow.core.filter.CorrelationIdFilter;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.dto.request.DisableMfaRequest;
import com.finflow.modules.auth.dto.request.MfaCodeRequest;
import com.finflow.modules.auth.dto.request.MfaVerificationRequest;
import com.finflow.modules.auth.dto.response.AuthSuccessResponse;
import com.finflow.modules.auth.dto.response.MessageResponse;
import com.finflow.modules.auth.dto.response.MfaSetupResponse;
import com.finflow.modules.auth.service.TotpService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.slf4j.MDC;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth/mfa")
public class MfaController {
    private final TotpService totp;

    public MfaController(TotpService totp) {
        this.totp = totp;
    }

    @PostMapping("/setup")
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'AUTH:MFA_SETUP')")
    public ResponseEntity<MfaSetupResponse> setup(@AuthenticationPrincipal UserPrincipal principal) {
        return sensitive(totp.generateSetupSecret(principal.getUserId()));
    }

    @PostMapping("/confirm")
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'AUTH:MFA_CONFIRM')")
    public ResponseEntity<MessageResponse> confirm(@AuthenticationPrincipal UserPrincipal principal,
                                                    @Valid @RequestBody MfaCodeRequest request) {
        totp.confirmSetup(principal.getUserId(), request.getCode());
        return ResponseEntity.ok(new MessageResponse("MFA enabled"));
    }

    @PostMapping("/verify")
    @PreAuthorize("@jwtTokenProvider.hasMfaChallengePrivilege(#request.mfaToken, 'AUTH:MFA_VERIFY')")
    public ResponseEntity<AuthSuccessResponse> verify(@Valid @RequestBody MfaVerificationRequest request,
                                                      HttpServletRequest httpRequest) {
        String userAgent = httpRequest.getHeader("User-Agent");
        return sensitive(totp.verifyChallenge(request.getMfaToken(), request.getCode(),
                MDC.get(CorrelationIdFilter.MDC_CLIENT_IP_KEY), userAgent != null ? userAgent : "Unknown"));
    }

    @PostMapping("/disable")
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'AUTH:MFA_DISABLE')")
    public ResponseEntity<MessageResponse> disable(@AuthenticationPrincipal UserPrincipal principal,
                                                    @Valid @RequestBody DisableMfaRequest request) {
        totp.disableMfa(principal.getUserId(), request.getPassword(), request.getCode());
        return ResponseEntity.ok(new MessageResponse("MFA disabled"));
    }

    private static <T> ResponseEntity<T> sensitive(T body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
