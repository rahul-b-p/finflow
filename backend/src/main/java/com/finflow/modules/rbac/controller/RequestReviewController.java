package com.finflow.modules.rbac.controller;

import com.finflow.core.exception.RbacProblemException;
import com.finflow.modules.rbac.generated.api.RequestReviewApi;
import com.finflow.modules.rbac.generated.dto.QueuePage;
import com.finflow.modules.rbac.generated.dto.RequestSummary;
import com.finflow.modules.rbac.generated.dto.ReviewDecision;
import com.finflow.modules.rbac.generated.dto.ReviewDetail;
import com.finflow.modules.rbac.service.RequestReviewService;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.RestController;

import java.util.function.Supplier;

import static com.finflow.core.exception.RbacProblemException.Code.RBAC_UNAVAILABLE;
import static com.finflow.modules.rbac.service.RequestReviewService.REQUEST_REVIEW;

@RestController
@PreAuthorize("@rbacPrivileges.allows(authentication, '" + REQUEST_REVIEW + "')")
public class RequestReviewController implements RequestReviewApi {
    private final RequestReviewService reviews;

    public RequestReviewController(RequestReviewService reviews) {
        this.reviews = reviews;
    }

    @Override
    public ResponseEntity<QueuePage> listPendingPrivilegeRequests(Integer page, Integer size) {
        return privateResponse(() -> reviews.queue(page, size));
    }

    @Override
    public ResponseEntity<ReviewDetail> getPrivilegeRequestForReview(String requestRef) {
        return privateResponse(() -> reviews.detail(requestRef));
    }

    @Override
    public ResponseEntity<RequestSummary> decidePrivilegeRequest(String requestRef, ReviewDecision decision) {
        return privateResponse(() -> reviews.decide(requestRef, decision.getDecision()));
    }

    private static <T> ResponseEntity<T> privateResponse(Supplier<T> operation) {
        try {
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON)
                    .cacheControl(CacheControl.noStore().cachePrivate()).body(operation.get());
        } catch (TransactionException unavailable) {
            // Transaction begin/commit can fail outside the service method body.
            throw new RbacProblemException(RBAC_UNAVAILABLE);
        }
    }
}
