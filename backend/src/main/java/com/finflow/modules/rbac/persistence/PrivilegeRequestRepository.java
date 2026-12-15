package com.finflow.modules.rbac.persistence;

import com.finflow.core.crypto.AesGcmCryptoConverter;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

@Repository
public class PrivilegeRequestRepository {
    private static final String COLUMNS = "id, requester_id, privilege_code, status, submitted_at, reviewer_id, decided_at";
    private static final RowMapper<Request> REQUEST_MAPPER = (rs, row) -> new Request(
            rs.getObject("id", UUID.class), rs.getObject("requester_id", UUID.class), rs.getString("privilege_code"),
            Status.valueOf(rs.getString("status")), rs.getObject("submitted_at", OffsetDateTime.class),
            rs.getObject("reviewer_id", UUID.class), rs.getObject("decided_at", OffsetDateTime.class));

    private final NamedParameterJdbcTemplate jdbc;
    private final AesGcmCryptoConverter reasons = new AesGcmCryptoConverter();

    public PrivilegeRequestRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public enum Status { REQUESTED, APPROVED, REJECTED }

    public record Request(UUID id, UUID requesterId, String privilegeCode, Status status, OffsetDateTime submittedAt,
                          UUID reviewerId, OffsetDateTime decidedAt) {}

    public record Page(List<Request> items, boolean hasMore) {
        public Page {
            items = List.copyOf(items);
        }
    }

    /** Empty means the partial unique index found another pending request. Caller holds the requester account lock. */
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<Request> insertPending(UUID requesterId, String privilegeCode, String reason) {
        return jdbc.query("""
                INSERT INTO rbac_requests (requester_id, privilege_code, reason)
                VALUES (:requesterId, :code, :reason)
                ON CONFLICT (requester_id, privilege_code) WHERE status = 'REQUESTED' DO NOTHING
                RETURNING
                """ + COLUMNS, Map.of("requesterId", requesterId, "code", privilegeCode,
                "reason", reasons.convertToDatabaseColumn(reason)), REQUEST_MAPPER).stream().findFirst();
    }

    public Optional<Request> findById(UUID id) {
        return jdbc.query("SELECT " + COLUMNS + " FROM rbac_requests WHERE id = :id",
                Map.of("id", id), REQUEST_MAPPER).stream().findFirst();
    }

    /** Only call from an authorized, scoped review-detail operation. No other read selects the reason. */
    public Optional<String> readReasonForReview(UUID id) {
        return jdbc.query("SELECT reason FROM rbac_requests WHERE id = :id", Map.of("id", id),
                (rs, row) -> reasons.convertToEntityAttribute(rs.getString("reason"))).stream().findFirst();
    }

    public Page listForRequester(UUID requesterId, int page, int size) {
        return page(jdbc.query("SELECT " + COLUMNS + """
                 FROM rbac_requests WHERE requester_id = :requesterId
                 ORDER BY submitted_at DESC, id DESC LIMIT :limit OFFSET :offset
                """, Map.of("requesterId", requesterId, "limit", size + 1, "offset", (long) page * size),
                REQUEST_MAPPER), size);
    }

    public Page listPendingExcluding(UUID reviewerId, int page, int size) {
        return page(jdbc.query("SELECT " + COLUMNS + """
                 FROM rbac_requests WHERE status = 'REQUESTED' AND requester_id <> :reviewerId
                 ORDER BY submitted_at, id LIMIT :limit OFFSET :offset
                """, Map.of("reviewerId", reviewerId, "limit", size + 1, "offset", (long) page * size),
                REQUEST_MAPPER), size);
    }

    public Map<String, Status> latestStatuses(UUID requesterId) {
        return Objects.requireNonNull(jdbc.query("""
                SELECT DISTINCT ON (privilege_code) privilege_code, status
                FROM rbac_requests WHERE requester_id = :requesterId
                ORDER BY privilege_code, submitted_at DESC, id DESC
                """, Map.of("requesterId", requesterId), rs -> {
            var statuses = new HashMap<String, Status>();
            while (rs.next()) {
                statuses.put(rs.getString("privilege_code"), Status.valueOf(rs.getString("status")));
            }
            return Map.copyOf(statuses);
        }));
    }

    /** Acquire after the actor and requester account locks. Recheck scope and state on the returned row. */
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<Request> lockById(UUID id) {
        return jdbc.query("SELECT " + COLUMNS + " FROM rbac_requests WHERE id = :id FOR UPDATE",
                Map.of("id", id), REQUEST_MAPPER).stream().findFirst();
    }

    /** Caller holds the request lock and checks eligibility. Empty means missing or already terminal. */
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<Request> decidePending(UUID id, UUID reviewerId, Status outcome) {
        if (outcome != Status.APPROVED && outcome != Status.REJECTED) {
            throw new IllegalArgumentException("A decision must be terminal");
        }
        return jdbc.query("""
                UPDATE rbac_requests SET status = :status, reviewer_id = :reviewerId, decided_at = statement_timestamp()
                WHERE id = :id AND status = 'REQUESTED'
                RETURNING
                """ + COLUMNS, Map.of("id", id, "reviewerId", reviewerId, "status", outcome.name()),
                REQUEST_MAPPER).stream().findFirst();
    }

    private static Page page(List<Request> rows, int size) {
        boolean hasMore = rows.size() > size;
        return new Page(hasMore ? rows.subList(0, size) : rows, hasMore);
    }
}
