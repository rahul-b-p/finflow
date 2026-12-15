package com.finflow.modules.rbac.service;

import com.finflow.core.exception.RbacProblemException;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.rbac.audit.RbacAuditWriter;
import com.finflow.modules.rbac.generated.dto.FeatureLabel;
import com.finflow.modules.rbac.generated.dto.MemberFeature;
import com.finflow.modules.rbac.generated.dto.MemberFeature.AccessStatusEnum;
import com.finflow.modules.rbac.generated.dto.RequestPage;
import com.finflow.modules.rbac.generated.dto.RequestStatus;
import com.finflow.modules.rbac.generated.dto.RequestSummary;
import com.finflow.modules.rbac.persistence.PrivilegeRequestRepository;
import com.finflow.modules.rbac.persistence.PrivilegeRequestRepository.Request;
import com.finflow.modules.rbac.persistence.PrivilegeRequestRepository.Status;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.persistence.RbacAccessRepository.Privilege;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import com.finflow.modules.rbac.security.RbacReferenceResolver;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import static com.finflow.core.exception.RbacProblemException.Code.*;
import static com.finflow.modules.rbac.security.RbacReferenceResolver.Purpose.REQUEST;

@Service
public class MemberRequestService {
    public static final String FEATURE_READ = "RBAC:FEATURE_READ";
    public static final String REQUEST_CREATE = "RBAC:REQUEST_CREATE";
    private static final String END_USER = "END_USER";

    private final RbacPrivilegeEvaluator privileges;
    private final RbacIdentityPort identities;
    private final RbacAccessRepository access;
    private final PrivilegeRequestRepository requests;
    private final RbacReferenceResolver references;
    private final RbacAuditWriter audit;

    public MemberRequestService(RbacPrivilegeEvaluator privileges, RbacIdentityPort identities,
                                RbacAccessRepository access, PrivilegeRequestRepository requests,
                                RbacReferenceResolver references, RbacAuditWriter audit) {
        this.privileges = privileges;
        this.identities = identities;
        this.access = access;
        this.requests = requests;
        this.references = references;
        this.audit = audit;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public List<MemberFeature> features() {
        UUID memberId = requireFeatureReader();
        var effective = access.effectivePrivileges(memberId, END_USER);
        var latest = requests.latestStatuses(memberId);
        return access.listPrivileges().stream()
                .filter(feature -> feature.requestable() || (feature.defaultEligible() && effective.contains(feature.code())))
                .map(feature -> {
                    var status = featureStatus(effective.contains(feature.code()), latest.get(feature.code()));
                    boolean canRequest = effective.contains(REQUEST_CREATE) && feature.requestable()
                            && (status == AccessStatusEnum.AVAILABLE || status == AccessStatusEnum.REJECTED);
                    return new MemberFeature(feature.code(), feature.label(), status, canRequest);
                })
                .toList();
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public RequestPage history(int page, int size) {
        UUID memberId = requireFeatureReader();
        if (page < 0 || size < 1 || size > 100) {
            throw new RbacProblemException(VALIDATION_FAILED);
        }
        var history = requests.listForRequester(memberId, page, size);
        if (history.items().isEmpty()) {
            return new RequestPage(page, false, List.of());
        }
        var catalog = access.listPrivileges().stream().collect(Collectors.toMap(Privilege::code, Function.identity()));
        return new RequestPage(page, history.hasMore(), history.items().stream()
                .map(request -> summary(request, catalog.get(request.privilegeCode()))).toList());
    }

    @Transactional
    public RequestSummary submit(String code, String reason) {
        UUID memberId = privileges.actor().getUserId();
        String trimmed = reason == null ? "" : reason.strip();
        if (code == null || trimmed.isBlank() || trimmed.length() > 1000) {
            throw new RbacProblemException(VALIDATION_FAILED);
        }
        // Submit does not consume the baseline. Lock the member before rechecking authority and touching requests.
        var account = identities.lockAccounts(List.of(memberId)).get(memberId);
        privileges.require(REQUEST_CREATE);
        requireActiveMember(account);
        var feature = access.findPrivilege(code).filter(Privilege::requestable)
                .orElseThrow(() -> new RbacProblemException(VALIDATION_FAILED));
        if (access.effectivePrivileges(memberId, END_USER).contains(code)) {
            throw new RbacProblemException(PRIVILEGE_ALREADY_GRANTED);
        }
        var request = requests.insertPending(memberId, code, trimmed)
                .orElseThrow(() -> new RbacProblemException(REQUEST_ALREADY_PENDING));
        try {
            audit.record("rbac_requests", request.id().toString(), "INSERT", null,
                    Map.of("privilege_code", request.privilegeCode(), "status", request.status().name()), memberId);
        } catch (IllegalStateException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
        return summary(request, feature);
    }

    private UUID requireFeatureReader() {
        UUID memberId = privileges.actor().getUserId();
        privileges.require(FEATURE_READ);
        requireActiveMember(identities.find(memberId).orElse(null));
        return memberId;
    }

    private static void requireActiveMember(RbacIdentityPort.Account account) {
        if (account == null || !"ACTIVE".equals(account.status())) {
            throw new RbacProblemException(INVALID_CREDENTIALS);
        }
        if (!END_USER.equals(account.role())) {
            throw new RbacProblemException(ACCESS_DENIED);
        }
    }

    private static AccessStatusEnum featureStatus(boolean granted, Status latest) {
        if (granted) return AccessStatusEnum.GRANTED;
        if (latest == Status.REQUESTED) return AccessStatusEnum.REQUESTED;
        if (latest == Status.REJECTED) return AccessStatusEnum.REJECTED;
        return AccessStatusEnum.AVAILABLE;
    }

    private RequestSummary summary(Request request, Privilege feature) {
        if (feature == null) throw new RbacProblemException(RBAC_UNAVAILABLE);
        return new RequestSummary(references.encode(request.id(), REQUEST),
                new FeatureLabel(feature.code(), feature.label()), RequestStatus.valueOf(request.status().name()),
                request.submittedAt()).decidedAt(request.decidedAt());
    }
}
