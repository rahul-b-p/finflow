package com.finflow.modules.rbac.controller;

import com.finflow.modules.rbac.generated.api.MemberRequestsApi;
import com.finflow.modules.rbac.generated.dto.CreateRequest;
import com.finflow.modules.rbac.generated.dto.MemberFeature;
import com.finflow.modules.rbac.generated.dto.RequestPage;
import com.finflow.modules.rbac.generated.dto.RequestSummary;
import com.finflow.modules.rbac.service.MemberRequestService;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

import static com.finflow.modules.rbac.service.MemberRequestService.FEATURE_READ;
import static com.finflow.modules.rbac.service.MemberRequestService.REQUEST_CREATE;

@RestController
public class MemberRequestController implements MemberRequestsApi {
    private final MemberRequestService requests;

    public MemberRequestController(MemberRequestService requests) {
        this.requests = requests;
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + FEATURE_READ + "')")
    public ResponseEntity<List<MemberFeature>> listMyFeatures() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore().cachePrivate()).body(requests.features());
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + FEATURE_READ + "')")
    public ResponseEntity<RequestPage> listMyPrivilegeRequests(Integer page, Integer size) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore().cachePrivate()).body(requests.history(page, size));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + REQUEST_CREATE + "')")
    public ResponseEntity<RequestSummary> createPrivilegeRequest(CreateRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore().cachePrivate())
                .body(requests.submit(request.getPrivilege(), request.getReason()));
    }
}
