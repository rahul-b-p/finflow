package com.finflow.modules.admin.people;

import com.finflow.modules.foundation.service.AccountLifecyclePort.LifecycleAction;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

@Repository
public class LifecycleActionRepository {

    private static final RowMapper<RecordedAction> ACTION_MAPPER = (rs, rowNum) -> new RecordedAction(
            rs.getObject("id", UUID.class),
            rs.getObject("account_id", UUID.class),
            rs.getObject("actor_id", UUID.class),
            LifecycleAction.valueOf(rs.getString("action")),
            rs.getString("previous_status"),
            rs.getString("new_status"),
            rs.getLong("management_revision"),
            rs.getObject("occurred_at", OffsetDateTime.class).toInstant());

    private final JdbcTemplate jdbc;

    public LifecycleActionRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** The caller must append the matching audit revisions within the same transaction. */
    @Transactional(propagation = Propagation.MANDATORY)
    public RecordedAction insert(UUID accountId, UUID actorId, LifecycleAction action,
                                 String previousStatus, String newStatus, long managementRevision) {
        Objects.requireNonNull(accountId, "accountId");
        Objects.requireNonNull(actorId, "actorId");
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(previousStatus, "previousStatus");
        Objects.requireNonNull(newStatus, "newStatus");
        return jdbc.query("""
                INSERT INTO admin_lifecycle_actions (account_id, actor_id, action, previous_status, new_status, management_revision)
                VALUES (?, ?, ?, ?, ?, ?)
                RETURNING id, account_id, actor_id, action, previous_status, new_status, management_revision, occurred_at
                """, statement -> {
            statement.setObject(1, accountId);
            statement.setObject(2, actorId);
            statement.setString(3, action.name());
            statement.setString(4, previousStatus);
            statement.setString(5, newStatus);
            statement.setLong(6, managementRevision);
        }, ACTION_MAPPER).stream().findFirst()
                .orElseThrow(() -> new IllegalStateException("Lifecycle action insert did not return a row"));
    }

    public record RecordedAction(UUID id, UUID accountId, UUID actorId, LifecycleAction action,
                                 String previousStatus, String newStatus, long managementRevision, Instant occurredAt) {
        public Map<String, Object> auditDiff(String protectedTarget) {
            return Map.of("after", Map.of(
                    "target_ref", protectedTarget,
                    "action", action.name(),
                    "previous_status", previousStatus,
                    "new_status", newStatus,
                    "management_revision", managementRevision,
                    "occurred_at", occurredAt.toString()));
        }
    }
}
