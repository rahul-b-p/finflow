package com.finflow.core.audit;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.UUID;

@Service
public class EntityAuditService {

    private static final Logger log = LoggerFactory.getLogger(EntityAuditService.class);
    private static final ObjectMapper STRICT_JSON = new ObjectMapper();

    private final JdbcTemplate jdbcTemplate;
    private final EntityDiffGenerator diffGenerator;

    public EntityAuditService(JdbcTemplate jdbcTemplate, EntityDiffGenerator diffGenerator) {
        this.jdbcTemplate = jdbcTemplate;
        this.diffGenerator = diffGenerator;
        AuditInterceptor.registerServices(this, diffGenerator);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void recordMutation(String tableName, UUID entityId, String revType, Map<String, Object> diffData, String actor, String ip) {
        String sql = String.format(
                "INSERT INTO %s_aud (id, rev_type, diff_data, modified_by, ip_address, rev_timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                tableName
        );

        String jsonDiff = diffGenerator.toJsonString(diffData);
        Timestamp now = Timestamp.from(Instant.now());

        try {
            jdbcTemplate.update(sql, entityId, revType, jsonDiff, actor != null ? actor : "SYSTEM_BOOTSTRAP", ip, now);
            log.debug("Recorded audit record for {} id={} revType={}", tableName, entityId, revType);
        } catch (Exception e) {
            log.error("Failed to write shadow audit record to {}_aud for entity {}", tableName, entityId, e);
            throw e;
        }
    }

    public enum RevisionTarget {
        USERS("users_aud"),
        USER_ROLES("user_roles_aud"),
        ROLE_PRIVILEGES("rbac_role_privileges_aud"),
        DEFAULT_POLICY("rbac_default_policy_aud"),
        DEFAULT_PRIVILEGES("rbac_default_privileges_aud"),
        MEMBER_GRANTS("rbac_member_grants_aud"),
        REQUESTS("rbac_requests_aud"); // Provisioned by the request migration.

        private final String insertSql;

        RevisionTarget(String shadow) {
            boolean legacy = "users_aud".equals(shadow);
            insertSql = "INSERT INTO " + shadow + " (" + (legacy ? "id" : "entity_id")
                    + ", rev_type, diff_data, modified_by, ip_address, rev_timestamp) VALUES (?, ?, "
                    + (legacy ? "?" : "CAST(? AS jsonb)") + ", ?, ?, ?)";
        }
    }

    /** Appends a pre-sanitized revision; unlike the generic listener path, serialization must not fall back. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void appendRevision(RevisionTarget target, String key, String operation, Map<String, Object> diff,
                               String protectedActor, String protectedIp) {
        final String json;
        try {
            json = STRICT_JSON.writeValueAsString(diff);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Could not serialize audit revision");
        }

        try {
            // Bind directly so Spring's parameter-binding trace does not emit audit contents.
            int written = jdbcTemplate.update(target.insertSql, statement -> {
                if (target == RevisionTarget.USERS) {
                    statement.setObject(1, UUID.fromString(key));
                } else {
                    statement.setString(1, key);
                }
                statement.setString(2, operation);
                statement.setString(3, json);
                statement.setString(4, protectedActor);
                statement.setString(5, protectedIp);
                statement.setObject(6, OffsetDateTime.now(ZoneOffset.UTC));
            });
            if (written != 1) {
                throw new IllegalStateException("Audit revision did not insert exactly one row");
            }
        } catch (DataAccessException e) {
            // Database exception detail can contain the complete failing row.
            throw new IllegalStateException("Could not append audit revision to " + target.name());
        }
    }
}
