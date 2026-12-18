package com.finflow.modules.admin.registration;

import com.finflow.core.audit.AuditAttribution;
import com.finflow.core.audit.EntityAuditService;
import com.finflow.modules.admin.generated.dto.AccountStatus;
import com.finflow.modules.admin.generated.dto.Decision;
import com.finflow.modules.admin.generated.dto.OperationsOverview;
import com.finflow.modules.admin.generated.dto.RecordedDecision;
import com.finflow.modules.admin.generated.dto.Registration;
import com.finflow.modules.admin.generated.dto.RegistrationPage;
import com.finflow.modules.admin.security.AdminReferenceResolver;
import com.finflow.modules.admin.web.AdminProblemException;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.foundation.service.RegistrationReadPort;
import com.finflow.modules.foundation.service.RegistrationReadPort.Applicant;
import com.finflow.modules.rbac.service.AccountApprovalService;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import static com.finflow.core.audit.EntityAuditService.RevisionTarget.REGISTRATION_DECISIONS;
import static com.finflow.modules.admin.security.AdminReferenceResolver.Purpose.REGISTRATION;
import static com.finflow.modules.admin.security.AdminReferenceResolver.Purpose.REGISTRATION_CURSOR;
import static com.finflow.modules.admin.web.AdminProblemException.Code.ADMIN_UNAVAILABLE;
import static com.finflow.modules.admin.web.AdminProblemException.Code.RESOURCE_NOT_FOUND;
import static com.finflow.modules.admin.web.AdminProblemException.Code.VALIDATION_FAILED;

@Service
public class RegistrationService {
    private static final String CAN_READ = "@rbacPrivileges.allows(authentication, 'ADMIN:REGISTRATION_READ')";
    private static final String CAN_DECIDE = "@rbacPrivileges.allows(authentication, 'ADMIN:REGISTRATION_DECIDE')";

    private final RegistrationReadPort applicants;
    private final RegistrationDecisionRepository decisions;
    private final AccountApprovalService approvals;
    private final AdminReferenceResolver references;
    private final EntityAuditService audit;
    private final AuditAttribution attribution;

    public RegistrationService(RegistrationReadPort applicants, RegistrationDecisionRepository decisions,
                               AccountApprovalService approvals, AdminReferenceResolver references,
                               EntityAuditService audit, AuditAttribution attribution) {
        this.applicants = applicants;
        this.decisions = decisions;
        this.approvals = approvals;
        this.references = references;
        this.audit = audit;
        this.attribution = attribution;
    }

    @PreAuthorize(CAN_READ)
    public OperationsOverview overview() {
        return new OperationsOverview(applicants.countPending());
    }

    @PreAuthorize(CAN_READ)
    public RegistrationPage listPending(String cursor, int size) {
        if (size < 1 || size > 100) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        var after = cursor == null ? null : applicants.findPosition(references.decode(cursor, REGISTRATION_CURSOR))
                .orElseThrow(() -> new AdminProblemException(VALIDATION_FAILED));
        var rows = applicants.listPending(after, size + 1);
        var items = rows.stream().limit(size).map(applicant -> registration(applicant, null)).toList();
        var page = new RegistrationPage(items);
        if (rows.size() > size) {
            page.setNextCursor(references.encode(rows.get(size - 1).id(), REGISTRATION_CURSOR));
        }
        return page;
    }

    @PreAuthorize(CAN_READ)
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Registration detail(String reference) {
        UUID id = references.decode(reference, REGISTRATION);
        // Read both sources in one snapshot so a concurrent decision cannot split eligibility from evidence.
        var decision = decisions.findByApplicantId(id);
        var applicant = decision.isPresent() ? applicants.findDecidedApplicant(id) : applicants.findPending(id);
        return registration(applicant.filter(row -> !AccountStatus.DELETED.name().equals(row.status()))
                .orElseThrow(() -> new AdminProblemException(RESOURCE_NOT_FOUND)), decision.orElse(null));
    }

    @PreAuthorize(CAN_READ + " and " + CAN_DECIDE)
    public Registration decide(String reference, Decision choice) {
        if (choice == null) {
            throw new AdminProblemException(VALIDATION_FAILED);
        }
        UUID id = references.decode(reference, REGISTRATION);
        boolean approve = choice == Decision.APPROVED;
        var outcome = approve ? RegistrationDecisionRepository.Outcome.APPROVED
                : RegistrationDecisionRepository.Outcome.REJECTED;
        try {
            return approvals.decidePendingRegistration(id, approve, new AccountApprovalService.RegistrationDecisionHandler<>() {
                @Override
                public Optional<Registration> replay(RbacIdentityPort.Account target) {
                    return decisions.findByApplicantId(target.id()).map(RegistrationService.this::decidedRegistration);
                }

                @Override
                public Registration record(RbacIdentityPort.Account transitioned, UUID reviewerId, Long baselineRevision) {
                    var decision = decisions.insert(transitioned.id(), outcome, reviewerId, baselineRevision);
                    audit.appendRevision(REGISTRATION_DECISIONS, decision.applicantId().toString(), "INSERT",
                            decision.auditDiff(), reviewerId);
                    return decidedRegistration(decision);
                }
            });
        } catch (IllegalStateException unavailable) {
            // The approval transaction has rolled back; audit writes deliberately discard database details.
            throw new AdminProblemException(ADMIN_UNAVAILABLE);
        }
    }

    private Registration decidedRegistration(RegistrationDecisionRepository.Decision decision) {
        var applicant = applicants.findDecidedApplicant(decision.applicantId())
                .orElseThrow(() -> new AdminProblemException(ADMIN_UNAVAILABLE));
        return registration(applicant, decision);
    }

    private Registration registration(Applicant applicant, RegistrationDecisionRepository.Decision decision) {
        var response = new Registration(references.encode(applicant.id(), REGISTRATION),
                (applicant.firstName() + " " + applicant.lastName()).strip(),
                applicant.createdAt().withOffsetSameInstant(ZoneOffset.UTC), AccountStatus.valueOf(applicant.status()));
        if (decision != null) {
            response.setDecision(new RecordedDecision(Decision.valueOf(decision.outcome().name()),
                    decision.decidedAt().atOffset(ZoneOffset.UTC), attribution.protectedActor(decision.reviewerId())));
        }
        return response;
    }
}
