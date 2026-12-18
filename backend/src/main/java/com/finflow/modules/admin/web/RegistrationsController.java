package com.finflow.modules.admin.web;

import com.finflow.modules.admin.generated.api.RegistrationsApi;
import com.finflow.modules.admin.generated.dto.OperationsOverview;
import com.finflow.modules.admin.generated.dto.Registration;
import com.finflow.modules.admin.generated.dto.RegistrationChoice;
import com.finflow.modules.admin.generated.dto.RegistrationPage;
import com.finflow.modules.admin.registration.RegistrationService;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class RegistrationsController implements RegistrationsApi {
    private final RegistrationService registrations;

    public RegistrationsController(RegistrationService registrations) {
        this.registrations = registrations;
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:REGISTRATION_READ')")
    public ResponseEntity<OperationsOverview> getOperationsOverview() {
        return noStore(registrations.overview());
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:REGISTRATION_READ')")
    public ResponseEntity<RegistrationPage> listPendingRegistrations(String cursor, Integer size) {
        return noStore(registrations.listPending(cursor, size));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:REGISTRATION_READ')")
    public ResponseEntity<Registration> getRegistration(String registrationRef) {
        return noStore(registrations.detail(registrationRef));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:REGISTRATION_READ') and @rbacPrivileges.allows(authentication, 'ADMIN:REGISTRATION_DECIDE')")
    public ResponseEntity<Registration> decideRegistration(String registrationRef, RegistrationChoice choice) {
        return noStore(registrations.decide(registrationRef, choice.getOutcome()));
    }

    private static <T> ResponseEntity<T> noStore(T body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
