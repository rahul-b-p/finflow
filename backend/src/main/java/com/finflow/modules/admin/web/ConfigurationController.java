package com.finflow.modules.admin.web;

import com.finflow.modules.admin.config.AuthenticationPolicyService;
import com.finflow.modules.admin.generated.api.ConfigurationApi;
import com.finflow.modules.admin.generated.dto.AuthenticationPolicy;
import com.finflow.modules.admin.generated.dto.SavePolicy;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ConfigurationController implements ConfigurationApi {

    private final AuthenticationPolicyService policyService;

    public ConfigurationController(AuthenticationPolicyService policyService) {
        this.policyService = policyService;
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:CONFIG_READ')")
    public ResponseEntity<AuthenticationPolicy> getAuthenticationPolicy() {
        return noStore(policyService.getCurrentPolicy());
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:CONFIG_READ') and @rbacPrivileges.allows(authentication, 'ADMIN:CONFIG_WRITE')")
    public ResponseEntity<AuthenticationPolicy> saveAuthenticationPolicy(SavePolicy savePolicy) {
        return noStore(policyService.savePolicy(savePolicy));
    }

    private static <T> ResponseEntity<T> noStore(T body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
