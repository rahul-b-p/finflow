package com.finflow.core.audit;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
public class EntityAuditService {

    private static final ObjectMapper STRICT_JSON = new ObjectMapper();
    private static final Set<String> OPERATIONS = Set.of("INSERT", "UPDATE", "DELETE");

    private final JdbcTemplate jdbcTemplate;
    private final AuditAttribution attribution;

    public EntityAuditService(JdbcTemplate jdbcTemplate, AuditAttribution attribution) {
        this.jdbcTemplate = jdbcTemplate;
        this.attribution = attribution;
    }

    public enum RevisionTarget {
        USERS("users_aud", true),
        FEDERATED_IDENTITIES("federated_identities_aud", true),
        TOTP_CREDENTIALS("user_totp_credentials_aud", true),
        USER_ROLES("user_roles_aud", false),
        ROLE_PRIVILEGES("rbac_role_privileges_aud", false),
        DEFAULT_POLICY("rbac_default_policy_aud", false),
        DEFAULT_PRIVILEGES("rbac_default_privileges_aud", false),
        MEMBER_GRANTS("rbac_member_grants_aud", false),
        REQUESTS("rbac_requests_aud", false),
        REGISTRATION_DECISIONS("admin_registration_decisions_aud", false),
        LIFECYCLE_ACTIONS("admin_lifecycle_actions_aud", false),
        AUTHENTICATION_POLICY("admin_authentication_policy_aud", false);

        private final String insertSql;
        private final boolean uuidKey;

        RevisionTarget(String shadow, boolean uuidKey) {
            this.uuidKey = uuidKey;
            insertSql = "INSERT INTO " + shadow + " (" + (uuidKey ? "id" : "entity_id")
                    + ", rev_type, diff_data, modified_by, ip_address, rev_timestamp) VALUES (?, ?, "
                    + (uuidKey ? "?" : "CAST(? AS jsonb)") + ", ?, ?, ?)";
        }

        static RevisionTarget forEntityTable(String table) {
            return switch (table) {
                case "users" -> USERS;
                case "federated_identities" -> FEDERATED_IDENTITIES;
                case "user_totp_credentials" -> TOTP_CREDENTIALS;
                default -> throw new IllegalStateException("Missing audit revision target");
            };
        }
    }

    /** Appends an allowlisted diff. The actor must come from authenticated server-side state, not request data. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void appendRevision(RevisionTarget target, String key, String operation, Map<String, Object> diff, UUID actor) {
        if (target == null || key == null || operation == null || !OPERATIONS.contains(operation) || diff == null) {
            throw new IllegalArgumentException("Invalid audit revision metadata");
        }
        final UUID id;
        final String json;
        try {
            id = target.uuidKey ? UUID.fromString(key) : null;
            json = STRICT_JSON.writeValueAsString(diff);
        } catch (IllegalArgumentException | JsonProcessingException e) {
            throw new IllegalStateException("Could not encode audit revision");
        }

        String protectedActor = attribution.protectedActor(actor);
        String maskedIp = attribution.maskedRemoteAddress();
        try {
            // Bind directly so Spring's parameter-binding trace does not emit audit contents.
            int written = jdbcTemplate.update(target.insertSql, statement -> {
                if (target.uuidKey) {
                    statement.setObject(1, id);
                } else {
                    statement.setString(1, key);
                }
                statement.setString(2, operation);
                statement.setString(3, json);
                statement.setString(4, protectedActor);
                statement.setString(5, maskedIp);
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
