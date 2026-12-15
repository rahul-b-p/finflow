package com.finflow.modules.rbac.controller;

import com.finflow.modules.rbac.generated.api.MyAccessApi;
import com.finflow.modules.rbac.generated.dto.EffectiveAccess;
import com.finflow.modules.rbac.service.MyAccessService;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class MyAccessController implements MyAccessApi {
    private final MyAccessService access;

    public MyAccessController(MyAccessService access) {
        this.access = access;
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + MyAccessService.SELF_READ + "')")
    public ResponseEntity<EffectiveAccess> getMyEffectiveAccess() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore().cachePrivate())
                .body(access.read(SecurityContextHolder.getContext().getAuthentication()));
    }
}
