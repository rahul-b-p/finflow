package com.finflow.modules.rbac.service;

import com.finflow.core.exception.DecryptionFailureException;
import com.finflow.core.exception.RbacProblemException;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.foundation.service.RbacIdentityPort.Account;
import com.finflow.modules.rbac.audit.RbacAuditWriter;
import com.finflow.modules.rbac.generated.dto.DecisionAction;
import com.finflow.modules.rbac.generated.dto.FeatureLabel;
import com.finflow.modules.rbac.generated.dto.QueueItem;
import com.finflow.modules.rbac.generated.dto.QueuePage;
import com.finflow.modules.rbac.generated.dto.RequestStatus;
import com.finflow.modules.rbac.generated.dto.RequestSummary;
import com.finflow.modules.rbac.generated.dto.ReviewDetail;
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

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import static com.finflow.core.exception.RbacProblemException.Code.*;
import static com.finflow.modules.rbac.security.RbacReferenceResolver.Purpose.REQUEST;

@Service
public class RequestReviewService {
    public static final String REQUEST_REVIEW = "RBAC:REQUEST_REVIEW";
    private static final String END_USER = "END_USER";

    private final RbacPrivilegeEvaluator privileges;
    private final RbacIdentityPort identities;
    private final RbacAccessRepository access;
    private final PrivilegeRequestRepository requests;
    private final RbacReferenceResolver references;
    private final RbacAuditWriter audit;

    public RequestReviewService(RbacPrivilegeEvaluator privileges, RbacIdentityPort identities,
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
    public QueuePage queue(int page, int size) {
        UUID reviewer = requireReviewer();
        if (page < 0 || size < 1 || size > 100) {
            throw new RbacProblemException(VALIDATION_FAILED);
        }
        var pending = requests.listPendingExcluding(reviewer, page, size);
        if (pending.items().isEmpty()) {
            return new QueuePage(page, false, List.of());
        }
        var catalog = access.listPrivileges().stream().collect(Collectors.toMap(Privilege::code, Function.identity()));
        String sessionId = privileges.actor().getSessionId();
        return new QueuePage(page, pending.hasMore(), pending.items().stream().map(request -> {
            var summary = summary(request, catalog.get(request.privilegeCode()));
            return new QueueItem(summary.getRequestRef(), summary.getFeature(), summary.getStatus(),
                    summary.getSubmittedAt(), maskedLabel(request.requesterId(), sessionId));
        }).toList());
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public ReviewDetail detail(String reference) {
        UUID reviewer = requireReviewer();
        var request = findScoped(references.decode(reference, REQUEST), reviewer);
        var feature = feature(request);
        Set<DecisionAction> allowed = Set.of();
        if (request.status() == Status.REQUESTED) {
            var requester = identities.find(request.requesterId()).orElseThrow(RequestReviewService::notFound);
            allowed = canApprove(requester, feature) ? Set.of(DecisionAction.APPROVE, DecisionAction.REJECT)
                    : Set.of(DecisionAction.REJECT);
        }
        String reason;
        try {
            reason = requests.readReasonForReview(request.id()).orElseThrow(RequestReviewService::notFound);
        } catch (DecryptionFailureException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
        var summary = summary(request, feature);
        return new ReviewDetail(summary.getRequestRef(), summary.getFeature(), summary.getStatus(), summary.getSubmittedAt(),
                maskedLabel(request.requesterId(), privileges.actor().getSessionId()), reason, allowed)
                .decidedAt(summary.getDecidedAt());
    }

    @Transactional(isolation = Isolation.READ_COMMITTED)
    public RequestSummary decide(String reference, DecisionAction action) {
        UUID reviewer = requireReviewer();
        if (action == null) throw new RbacProblemException(VALIDATION_FAILED);
        UUID id = references.decode(reference, REQUEST);
        var observed = findScoped(id, reviewer);

        // The identity port locks both accounts in UUID order. Take the request lock last.
        var accounts = identities.lockAccounts(List.of(reviewer, observed.requesterId()));
        privileges.require(REQUEST_REVIEW);
        var request = requests.lockById(id).orElseThrow(RequestReviewService::notFound);
        requireOtherRequester(request, reviewer);
        var requester = accounts.get(request.requesterId());
        if (requester == null || !observed.requesterId().equals(request.requesterId())) throw notFound();
        var feature = feature(request);
        if (request.status() != Status.REQUESTED) {
            return summary(request, feature);
        }

        boolean approve = action == DecisionAction.APPROVE;
        if (approve && !canApprove(requester, feature)) {
            throw new RbacProblemException(REQUEST_NO_LONGER_ELIGIBLE);
        }
        var outcome = approve ? Status.APPROVED : Status.REJECTED;
        var decided = requests.decidePending(id, reviewer, outcome)
                .orElseThrow(() -> new RbacProblemException(RBAC_UNAVAILABLE));

        try {
            if (approve && !access.effectivePrivileges(requester.id(), END_USER).contains(feature.code())) {
                access.grantRequest(requester.id(), feature.code(), id).ifPresent(grant ->
                        audit.record("rbac_member_grants", grant.accountId() + "/" + grant.privilegeCode(), "INSERT", null,
                                Map.of("privilege_code", grant.privilegeCode(), "origin", grant.origin().name()), reviewer));
            }
            audit.record("rbac_requests", id.toString(), "UPDATE", Map.of("status", request.status().name()),
                    Map.of("status", decided.status().name()), reviewer);
        } catch (IllegalStateException unavailable) {
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
        return summary(decided, feature);
    }

    private UUID requireReviewer() {
        privileges.require(REQUEST_REVIEW);
        return privileges.actor().getUserId();
    }

    private Request findScoped(UUID id, UUID reviewer) {
        var request = requests.findById(id).orElseThrow(RequestReviewService::notFound);
        requireOtherRequester(request, reviewer);
        return request;
    }

    private static void requireOtherRequester(Request request, UUID reviewer) {
        if (reviewer.equals(request.requesterId())) throw new RbacProblemException(ACCESS_DENIED);
    }

    private static RbacProblemException notFound() {
        return new RbacProblemException(RESOURCE_NOT_FOUND);
    }

    private Privilege feature(Request request) {
        return access.findPrivilege(request.privilegeCode()).orElseThrow(() -> new RbacProblemException(RBAC_UNAVAILABLE));
    }

    private static boolean canApprove(Account requester, Privilege feature) {
        return "ACTIVE".equals(requester.status()) && END_USER.equals(requester.role()) && feature.requestable();
    }

    private RequestSummary summary(Request request, Privilege feature) {
        if (feature == null) throw new RbacProblemException(RBAC_UNAVAILABLE);
        return new RequestSummary(references.encode(request.id(), REQUEST),
                new FeatureLabel(feature.code(), feature.label()), RequestStatus.valueOf(request.status().name()),
                request.submittedAt()).decidedAt(request.decidedAt());
    }

    private static String maskedLabel(UUID requester, String sessionId) {
        // A display-only alias, consistent within a reviewer's session without loading any requester PII.
        var alias = UUID.nameUUIDFromBytes(("finflow:review-label:" + sessionId + ":" + requester)
                .getBytes(StandardCharsets.UTF_8));
        return "Member •••• " + alias.toString().substring(0, 8);
    }
}
