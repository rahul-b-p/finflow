package com.finflow.modules.admin.registration;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Types;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

@Repository
public class RegistrationDecisionRepository {
    private static final RowMapper<Decision> DECISION_MAPPER = (rs, rowNum) -> new Decision(
            rs.getObject("applicant_id", UUID.class), Outcome.valueOf(rs.getString("outcome")),
            rs.getObject("reviewer_id", UUID.class), rs.getObject("decided_at", OffsetDateTime.class).toInstant(),
            rs.getObject("baseline_revision", Long.class));

    private final JdbcTemplate jdbc;

    public RegistrationDecisionRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<Decision> findByApplicantId(UUID applicantId) {
        return jdbc.query("""
                SELECT applicant_id, outcome, reviewer_id, decided_at, baseline_revision
                FROM admin_registration_decisions WHERE applicant_id = ?
                """, statement -> statement.setObject(1, applicantId), DECISION_MAPPER).stream().findFirst();
    }

    /** The caller must append the corresponding audit revision in the same transaction. */
    @Transactional(propagation = Propagation.MANDATORY)
    public Decision insert(UUID applicantId, Outcome outcome, UUID reviewerId, Long baselineRevision) {
        Objects.requireNonNull(applicantId, "applicantId");
        Objects.requireNonNull(outcome, "outcome");
        Objects.requireNonNull(reviewerId, "reviewerId");
        return jdbc.query("""
                INSERT INTO admin_registration_decisions (applicant_id, outcome, reviewer_id, baseline_revision)
                VALUES (?, ?, ?, ?)
                RETURNING applicant_id, outcome, reviewer_id, decided_at, baseline_revision
                """, statement -> {
            statement.setObject(1, applicantId);
            statement.setString(2, outcome.name());
            statement.setObject(3, reviewerId);
            statement.setObject(4, baselineRevision, Types.BIGINT);
        }, DECISION_MAPPER).stream().findFirst()
                .orElseThrow(() -> new IllegalStateException("Registration decision insert did not return a row"));
    }

    public enum Outcome { APPROVED, REJECTED }

    public record Decision(UUID applicantId, Outcome outcome, UUID reviewerId, Instant decidedAt, Long baselineRevision) {
        /** Actor attribution belongs in audit metadata; only decision fields go into the diff. */
        public Map<String, Object> auditDiff() {
            Map<String, Object> after = baselineRevision == null
                    ? Map.of("outcome", outcome.name(), "decided_at", decidedAt.toString())
                    : Map.of("outcome", outcome.name(), "decided_at", decidedAt.toString(),
                            "baseline_revision", baselineRevision);
            return Map.of("after", after);
        }
    }
}
