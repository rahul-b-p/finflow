package com.finflow.modules.foundation.service;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RegistrationReadPort {
    long countPending();

    List<Applicant> listPending(Position after, int limit);

    /** The anchor remains valid when its account is no longer pending. */
    Optional<Position> findPosition(UUID id);

    Optional<Applicant> findPending(UUID id);

    /** Only for applicants with established decision evidence. Deleted names are redacted. */
    Optional<Applicant> findDecidedApplicant(UUID id);

    record Position(UUID id, OffsetDateTime createdAt) {}

    record Applicant(UUID id, String firstName, String lastName, OffsetDateTime createdAt, String status) {}
}
