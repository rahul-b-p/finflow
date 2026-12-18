package com.finflow.core.audit;

import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import org.hibernate.bytecode.enhance.spi.LazyPropertyInitializer;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

@Component
public class EntityDiffGenerator {

    private static final Set<String> ACCOUNT_STATUSES = Set.of(
            "PENDING_APPROVAL", "ACTIVE", "REJECTED", "SUSPENDED", "DELETED", "INACTIVE", "LOCKED");

    private static final Map<RevisionTarget, Map<String, FieldPolicy>> FIELDS = Map.of(
            RevisionTarget.USERS, Map.of(
                    "email", FieldPolicy.PII, "firstName", FieldPolicy.PII, "lastName", FieldPolicy.PII,
                    "phone", FieldPolicy.PII, "passwordHash", FieldPolicy.PASSWORD,
                    "status", FieldPolicy.STATUS, "mustChangePassword", FieldPolicy.BOOLEAN,
                    "twoFactorEnabled", FieldPolicy.BOOLEAN, "failedLoginAttempts", FieldPolicy.COUNT,
                    "lastLoginAt", FieldPolicy.TIME),
            RevisionTarget.FEDERATED_IDENTITIES, Map.of("email", FieldPolicy.PII, "provider", FieldPolicy.PROVIDER),
            RevisionTarget.TOTP_CREDENTIALS, Map.of("secret", FieldPolicy.SECRET, "confirmedAt", FieldPolicy.TIME));

    Map<String, Object> changes(RevisionTarget target, String[] properties, Object[] before, Object[] after) {
        var fields = FIELDS.get(target);
        if (fields == null) {
            throw new IllegalStateException("Missing audit field allowlist");
        }
        Map<String, Object> diff = new LinkedHashMap<>();
        for (int i = 0; i < properties.length; i++) {
            var policy = fields.get(properties[i]);
            if (policy == null) {
                continue;
            }
            Object oldValue = before == null ? null : before[i];
            Object newValue = after == null ? null : after[i];
            if (oldValue == LazyPropertyInitializer.UNFETCHED_PROPERTY || newValue == LazyPropertyInitializer.UNFETCHED_PROPERTY) {
                throw new IllegalStateException("Missing allowlisted audit field state");
            }
            // Compare actual values: two different private values may have the same display mask.
            if (!Objects.equals(oldValue, newValue)) {
                Map<String, Object> change = new LinkedHashMap<>();
                change.put("old", policy.protect(oldValue));
                change.put("new", policy.protect(newValue));
                diff.put(properties[i], change);
            }
        }
        return diff;
    }

    private enum FieldPolicy {
        PII, PASSWORD, SECRET, STATUS, PROVIDER, BOOLEAN, COUNT, TIME;

        Object protect(Object value) {
            if (value == null) {
                return null;
            }
            return switch (this) {
                case PII -> "[PII_MASKED]";
                case PASSWORD -> "[PASSWORD_MASKED]";
                case SECRET -> "[SECRET_MASKED]";
                case STATUS -> value instanceof String status && ACCOUNT_STATUSES.contains(status) ? status : "[MASKED]";
                case PROVIDER -> "GOOGLE".equals(value) ? "GOOGLE" : "[MASKED]";
                case BOOLEAN -> value instanceof Boolean ? value : "[MASKED]";
                case COUNT -> value instanceof Integer ? value : "[MASKED]";
                case TIME -> value instanceof Instant instant ? instant.toString() : "[MASKED]";
            };
        }
    }
}
