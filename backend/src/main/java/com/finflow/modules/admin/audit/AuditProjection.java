package com.finflow.modules.admin.audit;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.audit.ModuleAuditCoverage.AuditedTable;
import com.finflow.modules.admin.generated.dto.AuditDetail.CaptureEnum;
import com.finflow.modules.admin.generated.dto.AuditOperation;
import com.finflow.modules.admin.generated.dto.FieldChange;
import com.finflow.modules.admin.generated.dto.FieldValue;
import com.finflow.modules.admin.generated.dto.FieldValue.StateEnum;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class AuditProjection {

    private static final ObjectMapper STRICT_JSON = new ObjectMapper();
    private static final Pattern VERIFIED_ACTOR = Pattern.compile("^v1:[A-Za-z0-9_-]{8,100}$");
    private static final Pattern MASKED_IPV4 = Pattern.compile("^(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.0/24$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9a-fA-F:]+$");
    private static final Set<String> ACCOUNT_STATUSES = Set.of(
            "PENDING_APPROVAL", "ACTIVE", "REJECTED", "SUSPENDED", "DELETED", "INACTIVE", "LOCKED");
    private static final Set<String> REQUEST_STATUSES = Set.of("REQUESTED", "APPROVED", "REJECTED");
    private static final Set<String> MASK_TOKENS = Set.of("[MASKED]", "[PII_MASKED]", "[PASSWORD_MASKED]", "[SECRET_MASKED]");

    private static final Map<String, SourceTemplate> CATALOG = buildCatalog();

    private AuditProjection() {}

    public enum FieldKind {
        SENSITIVE,
        PLAIN,
        ACCOUNT_STATUS,
        REQUEST_STATUS,
        PROVIDER
    }

    public record FieldSpec(String canonicalName, FieldKind kind) {}

    public record SourceTemplate(
            int ordinal,
            String module,
            String entityType,
            String expectedModule,
            String expectedDomainTable,
            String shadowTable,
            String keyColumn,
            boolean jsonbDiff,
            Map<String, FieldSpec> allowedFields
    ) {}

    public record ProjectedDetail(CaptureEnum capture, List<FieldChange> changes) {}

    public static SourceTemplate resolveTemplate(AuditedTable table) {
        if (!table.appendOnly()) {
            throw new IllegalStateException("Audit source must be append-only: " + table.shadowTable());
        }
        SourceTemplate template = CATALOG.get(table.shadowTable());
        if (template == null
                || !template.expectedModule().equals(table.module())
                || !template.expectedDomainTable().equals(table.domainTable())
                || !template.keyColumn().equals(table.entityKeyColumn())
                || template.jsonbDiff() != table.jsonbDiff()) {
            throw new IllegalStateException("Unrecognized or mismatched audit table registration: " + table.shadowTable());
        }
        return template;
    }

    public static boolean isVerifiedActor(String actor) {
        return actor != null && VERIFIED_ACTOR.matcher(actor).matches();
    }

    public static String projectActor(String rawModifiedBy) {
        return isVerifiedActor(rawModifiedBy) ? rawModifiedBy : null;
    }

    public static String normalizeMaskedIp(String rawIp) {
        if (rawIp == null || rawIp.length() > 48) {
            return null;
        }
        Matcher v4 = MASKED_IPV4.matcher(rawIp);
        if (v4.matches()) {
            for (int i = 1; i <= 3; i++) {
                if (Integer.parseInt(v4.group(i)) > 255) {
                    return null;
                }
            }
            return rawIp;
        }
        if (!rawIp.endsWith("/48")) {
            return null;
        }
        String addr = rawIp.substring(0, rawIp.length() - 3);
        if (addr.isEmpty() || !IPV6_CHARS.matcher(addr).matches()) {
            return null;
        }
        try {
            byte[] bytes = InetAddress.getByName(addr).getAddress();
            if (bytes.length != 16) {
                return null;
            }
            for (int i = 6; i < 16; i++) {
                if (bytes[i] != 0) {
                    return null;
                }
            }
            return "%x:%x:%x::/48".formatted(group(bytes, 0), group(bytes, 2), group(bytes, 4));
        } catch (UnknownHostException ignored) {
            return null;
        }
    }

    public static ProjectedDetail projectDetail(SourceTemplate source, AuditOperation operation, String rawDiff) {
        if (rawDiff == null || rawDiff.isBlank()) {
            return new ProjectedDetail(CaptureEnum.METADATA_ONLY, List.of());
        }
        final JsonNode root;
        try {
            root = STRICT_JSON.readTree(rawDiff);
        } catch (JsonProcessingException ignored) {
            return new ProjectedDetail(CaptureEnum.METADATA_ONLY, List.of());
        }
        if (root == null || !root.isObject() || root.isEmpty()) {
            return new ProjectedDetail(CaptureEnum.METADATA_ONLY, List.of());
        }

        if (isOldNewDiff(root)) {
            return projectOldNewDiff(source, operation, root);
        }
        if (isBeforeAfterMap(root)) {
            return projectBeforeAfter(source, operation, root);
        }
        return projectFlatSnapshot(source, operation, root);
    }

    private static boolean isOldNewDiff(JsonNode root) {
        var fields = root.fields();
        while (fields.hasNext()) {
            var entry = fields.next();
            JsonNode child = entry.getValue();
            if (!child.isObject() || child.isEmpty()) {
                return false;
            }
            var subNames = child.fieldNames();
            while (subNames.hasNext()) {
                String key = subNames.next();
                if (!"old".equals(key) && !"new".equals(key)) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isBeforeAfterMap(JsonNode root) {
        boolean hasContainer = false;
        var fields = root.fields();
        while (fields.hasNext()) {
            var entry = fields.next();
            String key = entry.getKey();
            if (!"before".equals(key) && !"after".equals(key)) {
                return false;
            }
            if (!entry.getValue().isObject()) {
                return false;
            }
            hasContainer = true;
        }
        return hasContainer;
    }

    private static ProjectedDetail projectOldNewDiff(SourceTemplate source, AuditOperation operation, JsonNode root) {
        List<FieldChange> changes = new ArrayList<>();
        Set<String> seenCanonical = new LinkedHashSet<>();
        var fields = root.fields();
        while (fields.hasNext()) {
            var entry = fields.next();
            FieldSpec spec = source.allowedFields().get(entry.getKey());
            if (spec == null || !seenCanonical.add(spec.canonicalName())) {
                continue;
            }
            JsonNode diffEntry = entry.getValue();
            FieldValue before = switch (operation) {
                case INSERT -> notApplicable();
                case UPDATE, DELETE -> diffEntry.has("old") ? convertValue(spec, diffEntry.get("old")) : notCaptured();
            };
            FieldValue after = switch (operation) {
                case DELETE -> notApplicable();
                case INSERT, UPDATE -> diffEntry.has("new") ? convertValue(spec, diffEntry.get("new")) : notCaptured();
            };
            changes.add(new FieldChange(spec.canonicalName(), before, after));
        }
        return changes.isEmpty()
                ? new ProjectedDetail(CaptureEnum.METADATA_ONLY, List.of())
                : new ProjectedDetail(CaptureEnum.DIFF, changes);
    }

    private static ProjectedDetail projectBeforeAfter(SourceTemplate source, AuditOperation operation, JsonNode root) {
        JsonNode beforeNode = root.get("before");
        JsonNode afterNode = root.get("after");
        boolean complete = switch (operation) {
            case INSERT -> beforeNode == null && afterNode != null;
            case DELETE -> beforeNode != null && afterNode == null;
            case UPDATE -> beforeNode != null && afterNode != null;
        };
        CaptureEnum capture = complete ? CaptureEnum.DIFF : CaptureEnum.SNAPSHOT;

        Set<String> rawKeys = new LinkedHashSet<>();
        if (beforeNode != null) {
            beforeNode.fieldNames().forEachRemaining(rawKeys::add);
        }
        if (afterNode != null) {
            afterNode.fieldNames().forEachRemaining(rawKeys::add);
        }

        List<FieldChange> changes = new ArrayList<>();
        Set<String> seenCanonical = new LinkedHashSet<>();
        for (String rawKey : rawKeys) {
            FieldSpec spec = source.allowedFields().get(rawKey);
            if (spec == null || !seenCanonical.add(spec.canonicalName())) {
                continue;
            }
            FieldValue before = switch (operation) {
                case INSERT -> beforeNode != null && beforeNode.has(rawKey)
                        ? convertValue(spec, beforeNode.get(rawKey))
                        : notApplicable();
                case DELETE, UPDATE -> beforeNode != null && beforeNode.has(rawKey)
                        ? convertValue(spec, beforeNode.get(rawKey))
                        : notCaptured();
            };
            FieldValue after = switch (operation) {
                case DELETE -> afterNode != null && afterNode.has(rawKey)
                        ? convertValue(spec, afterNode.get(rawKey))
                        : notApplicable();
                case INSERT, UPDATE -> afterNode != null && afterNode.has(rawKey)
                        ? convertValue(spec, afterNode.get(rawKey))
                        : notCaptured();
            };
            changes.add(new FieldChange(spec.canonicalName(), before, after));
        }
        return changes.isEmpty()
                ? new ProjectedDetail(CaptureEnum.METADATA_ONLY, List.of())
                : new ProjectedDetail(capture, changes);
    }

    private static ProjectedDetail projectFlatSnapshot(SourceTemplate source, AuditOperation operation, JsonNode root) {
        List<FieldChange> changes = new ArrayList<>();
        Set<String> seenCanonical = new LinkedHashSet<>();
        var fields = root.fields();
        while (fields.hasNext()) {
            var entry = fields.next();
            FieldSpec spec = source.allowedFields().get(entry.getKey());
            if (spec == null || entry.getValue().isContainerNode() || !seenCanonical.add(spec.canonicalName())) {
                continue;
            }
            FieldValue captured = convertValue(spec, entry.getValue());
            FieldValue before = switch (operation) {
                case INSERT -> notApplicable();
                case UPDATE -> notCaptured();
                case DELETE -> captured;
            };
            FieldValue after = switch (operation) {
                case INSERT, UPDATE -> captured;
                case DELETE -> notApplicable();
            };
            changes.add(new FieldChange(spec.canonicalName(), before, after));
        }
        return changes.isEmpty()
                ? new ProjectedDetail(CaptureEnum.METADATA_ONLY, List.of())
                : new ProjectedDetail(CaptureEnum.SNAPSHOT, changes);
    }

    private static FieldValue convertValue(FieldSpec spec, JsonNode node) {
        if (node == null || node.isNull()) {
            return new FieldValue(StateEnum.VALUE).displayValue(null);
        }
        if (spec.kind() == FieldKind.SENSITIVE) {
            return masked();
        }
        if (node.isTextual()) {
            String text = node.asText();
            if (MASK_TOKENS.contains(text)) {
                return masked();
            }
            return switch (spec.kind()) {
                case ACCOUNT_STATUS -> ACCOUNT_STATUSES.contains(text)
                        ? new FieldValue(StateEnum.VALUE).displayValue(text)
                        : masked();
                case REQUEST_STATUS -> REQUEST_STATUSES.contains(text)
                        ? new FieldValue(StateEnum.VALUE).displayValue(text)
                        : masked();
                case PROVIDER -> "GOOGLE".equals(text)
                        ? new FieldValue(StateEnum.VALUE).displayValue("GOOGLE")
                        : masked();
                case PLAIN -> new FieldValue(StateEnum.VALUE).displayValue(text);
                case SENSITIVE -> masked();
            };
        }
        if (node.isBoolean() || node.isNumber()) {
            return new FieldValue(StateEnum.VALUE).displayValue(node.asText());
        }
        return notCaptured();
    }

    private static FieldValue masked() {
        return new FieldValue(StateEnum.MASKED);
    }

    private static FieldValue notApplicable() {
        return new FieldValue(StateEnum.NOT_APPLICABLE);
    }

    private static FieldValue notCaptured() {
        return new FieldValue(StateEnum.NOT_CAPTURED);
    }

    private static int group(byte[] bytes, int index) {
        return ((bytes[index] & 255) << 8) | (bytes[index + 1] & 255);
    }

    private static Map<String, SourceTemplate> buildCatalog() {
        Map<String, SourceTemplate> catalog = new LinkedHashMap<>();
        register(catalog, 1, "FOUNDATION", "ACCOUNT", "foundation", "users", "users_aud", "id", false,
                orderedFields(
                        entry("email", "email", FieldKind.SENSITIVE),
                        entry("firstName", "firstName", FieldKind.SENSITIVE),
                        entry("first_name", "firstName", FieldKind.SENSITIVE),
                        entry("lastName", "lastName", FieldKind.SENSITIVE),
                        entry("last_name", "lastName", FieldKind.SENSITIVE),
                        entry("phone", "phone", FieldKind.SENSITIVE),
                        entry("passwordHash", "passwordHash", FieldKind.SENSITIVE),
                        entry("password_hash", "passwordHash", FieldKind.SENSITIVE),
                        entry("status", "status", FieldKind.ACCOUNT_STATUS),
                        entry("mustChangePassword", "mustChangePassword", FieldKind.PLAIN),
                        entry("must_change_password", "mustChangePassword", FieldKind.PLAIN),
                        entry("twoFactorEnabled", "twoFactorEnabled", FieldKind.PLAIN),
                        entry("two_factor_enabled", "twoFactorEnabled", FieldKind.PLAIN),
                        entry("failedLoginAttempts", "failedLoginAttempts", FieldKind.PLAIN),
                        entry("failed_login_attempts", "failedLoginAttempts", FieldKind.PLAIN),
                        entry("lastLoginAt", "lastLoginAt", FieldKind.PLAIN),
                        entry("last_login_at", "lastLoginAt", FieldKind.PLAIN)));
        register(catalog, 2, "AUTH", "FEDERATED_IDENTITY", "auth", "federated_identities", "federated_identities_aud", "id", false,
                orderedFields(
                        entry("email", "email", FieldKind.SENSITIVE),
                        entry("provider", "provider", FieldKind.PROVIDER)));
        register(catalog, 3, "AUTH", "TOTP_CREDENTIAL", "auth", "user_totp_credentials", "user_totp_credentials_aud", "id", false,
                orderedFields(
                        entry("secret", "secret", FieldKind.SENSITIVE),
                        entry("secretEncrypted", "secret", FieldKind.SENSITIVE),
                        entry("secret_encrypted", "secret", FieldKind.SENSITIVE),
                        entry("confirmedAt", "confirmedAt", FieldKind.PLAIN),
                        entry("confirmed_at", "confirmedAt", FieldKind.PLAIN)));
        register(catalog, 4, "RBAC", "PRIVILEGE_DEFINITION", "rbac", "rbac_privileges", "rbac_privileges_aud", "entity_id", true,
                orderedFields(
                        entry("code", "code", FieldKind.PLAIN),
                        entry("privilege_code", "code", FieldKind.PLAIN),
                        entry("label", "label", FieldKind.PLAIN),
                        entry("requestable", "requestable", FieldKind.PLAIN),
                        entry("default_eligible", "default_eligible", FieldKind.PLAIN)));
        register(catalog, 5, "RBAC", "ROLE_PRIVILEGE", "rbac", "rbac_role_privileges", "rbac_role_privileges_aud", "entity_id", true,
                orderedFields(
                        entry("role_name", "role_name", FieldKind.PLAIN),
                        entry("privilege_code", "privilege_code", FieldKind.PLAIN)));
        register(catalog, 6, "RBAC", "DEFAULT_POLICY", "rbac", "rbac_default_policy", "rbac_default_policy_aud", "entity_id", true,
                orderedFields(entry("revision", "revision", FieldKind.PLAIN)));
        register(catalog, 7, "RBAC", "DEFAULT_PRIVILEGE", "rbac", "rbac_default_privileges", "rbac_default_privileges_aud", "entity_id", true,
                orderedFields(entry("privilege_code", "privilege_code", FieldKind.PLAIN)));
        register(catalog, 8, "RBAC", "MEMBER_GRANT", "rbac", "rbac_member_grants", "rbac_member_grants_aud", "entity_id", true,
                orderedFields(
                        entry("privilege_code", "privilege_code", FieldKind.PLAIN),
                        entry("origin", "origin", FieldKind.PLAIN),
                        entry("baseline_revision", "baseline_revision", FieldKind.PLAIN)));
        register(catalog, 9, "RBAC", "PRIVILEGE_REQUEST", "rbac", "rbac_requests", "rbac_requests_aud", "entity_id", true,
                orderedFields(
                        entry("privilege_code", "privilege_code", FieldKind.PLAIN),
                        entry("status", "status", FieldKind.REQUEST_STATUS)));
        register(catalog, 10, "RBAC", "USER_ROLE", "rbac", "user_roles", "user_roles_aud", "entity_id", true,
                orderedFields(entry("role_name", "role_name", FieldKind.PLAIN)));
        register(catalog, 11, "ADMIN", "REGISTRATION_DECISION", "admin", "admin_registration_decisions", "admin_registration_decisions_aud", "entity_id", true,
                orderedFields(
                        entry("outcome", "outcome", FieldKind.PLAIN),
                        entry("decided_at", "decided_at", FieldKind.PLAIN),
                        entry("baseline_revision", "baseline_revision", FieldKind.PLAIN)));
        register(catalog, 12, "ADMIN", "LIFECYCLE_ACTION", "admin", "admin_lifecycle_actions", "admin_lifecycle_actions_aud", "entity_id", true,
                orderedFields(
                        entry("target_ref", "target_ref", FieldKind.PLAIN),
                        entry("action", "action", FieldKind.PLAIN),
                        entry("previous_status", "previous_status", FieldKind.ACCOUNT_STATUS),
                        entry("new_status", "new_status", FieldKind.ACCOUNT_STATUS),
                        entry("management_revision", "management_revision", FieldKind.PLAIN),
                        entry("occurred_at", "occurred_at", FieldKind.PLAIN)));
        register(catalog, 13, "ADMIN", "AUTHENTICATION_POLICY", "admin", "admin_authentication_policy", "admin_authentication_policy_aud", "entity_id", true,
                orderedFields(
                        entry("session_lifetime_minutes", "session_lifetime_minutes", FieldKind.PLAIN),
                        entry("two_factor_mode", "two_factor_mode", FieldKind.PLAIN),
                        entry("enforcement_generation", "enforcement_generation", FieldKind.PLAIN),
                        entry("revision", "revision", FieldKind.PLAIN)));
        return Map.copyOf(catalog);
    }

    private static void register(Map<String, SourceTemplate> catalog,
                                 int ordinal,
                                 String module,
                                 String entityType,
                                 String expectedModule,
                                 String expectedDomainTable,
                                 String shadowTable,
                                 String keyColumn,
                                 boolean jsonbDiff,
                                 Map<String, FieldSpec> allowedFields) {
        catalog.put(shadowTable, new SourceTemplate(
                ordinal, module, entityType, expectedModule, expectedDomainTable,
                shadowTable, keyColumn, jsonbDiff, allowedFields));
    }

    @SafeVarargs
    private static Map<String, FieldSpec> orderedFields(Map.Entry<String, FieldSpec>... entries) {
        Map<String, FieldSpec> map = new LinkedHashMap<>();
        for (var entry : entries) {
            map.put(entry.getKey(), entry.getValue());
        }
        return Map.copyOf(map);
    }

    private static Map.Entry<String, FieldSpec> entry(String rawKey, String canonical, FieldKind kind) {
        return Map.entry(rawKey, new FieldSpec(canonical, kind));
    }
}
