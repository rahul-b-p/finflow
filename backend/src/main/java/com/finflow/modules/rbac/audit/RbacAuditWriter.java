package com.finflow.modules.rbac.audit;

import com.finflow.core.audit.EntityAuditService;
import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import com.finflow.core.crypto.CryptoUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

@Service
public class RbacAuditWriter {

    private static final String HMAC = "HmacSHA256";
    private static final Pattern CODE = Pattern.compile("[A-Z][A-Z0-9_]*:[A-Z][A-Z0-9_]*");
    private static final Pattern UUID_KEY = Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Set<String> ROLES = Set.of("END_USER", "ADMIN", "SUPER_ADMIN");
    private static final Map<String, RevisionSpec> TABLES = Map.of(
            "users", new RevisionSpec(RevisionTarget.USERS, Set.of("status")),
            "user_roles", new RevisionSpec(RevisionTarget.USER_ROLES, Set.of("role_name")),
            "rbac_role_privileges", new RevisionSpec(RevisionTarget.ROLE_PRIVILEGES, Set.of("role_name", "privilege_code")),
            "rbac_default_policy", new RevisionSpec(RevisionTarget.DEFAULT_POLICY, Set.of("revision")),
            "rbac_default_privileges", new RevisionSpec(RevisionTarget.DEFAULT_PRIVILEGES, Set.of("privilege_code")),
            "rbac_member_grants", new RevisionSpec(RevisionTarget.MEMBER_GRANTS, Set.of("privilege_code", "origin", "baseline_revision")),
            "rbac_requests", new RevisionSpec(RevisionTarget.REQUESTS, Set.of("privilege_code", "status"))
    );

    private final EntityAuditService auditService;
    private final SecretKeySpec originKey;

    public RbacAuditWriter(EntityAuditService auditService,
                           @Value("${finflow.security.pii-encryption-key}") String encryptionKey) {
        this.auditService = auditService;
        try {
            byte[] key = Base64.getDecoder().decode(encryptionKey.trim());
            if (key.length != 32) {
                throw new IllegalArgumentException();
            }
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            originKey = new SecretKeySpec(mac.doFinal("finflow:rbac-audit-origin:v1".getBytes(StandardCharsets.UTF_8)), HMAC);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Invalid RBAC audit protection configuration");
        }
    }

    /**
     * Records one revision for a successful row mutation. Supply snapshots with database column names;
     * the absent side of an insert/delete may be null or empty. Keys are internal (slash-delimited for
     * composite keys). Pass the authorized actor from the command, never a client-supplied reference.
     * For activation, use an explicit SQL status update rather than a managed User update, so the
     * legacy Auth listener remains enabled but does not write a second revision for that transition.
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public void record(String table, String key, String operation, Map<String, ?> before, Map<String, ?> after, UUID actor) {
        RevisionSpec spec = table == null ? null : TABLES.get(table);
        if (spec == null || actor == null || !validKey(spec.target(), key) || operation == null) {
            throw new IllegalArgumentException("Invalid RBAC audit metadata");
        }
        Map<String, Object> oldValues = snapshot(spec, before);
        Map<String, Object> newValues = snapshot(spec, after);
        boolean valid = switch (operation) {
            case "INSERT" -> oldValues.isEmpty() && !newValues.isEmpty();
            case "UPDATE" -> !oldValues.isEmpty() && !newValues.isEmpty() && !oldValues.equals(newValues);
            case "DELETE" -> !oldValues.isEmpty() && newValues.isEmpty();
            default -> false;
        };
        if (!valid) {
            throw new IllegalArgumentException("Invalid RBAC audit change");
        }

        Map<String, Object> diff = new LinkedHashMap<>();
        if (spec.target() == RevisionTarget.USERS) {
            if (!"UPDATE".equals(operation) || !"PENDING_APPROVAL".equals(oldValues.get("status"))
                    || !"ACTIVE".equals(newValues.get("status"))) {
                throw new IllegalArgumentException("RBAC user audit supports activation only");
            }
            diff.put("status", Map.of("old", oldValues.get("status"), "new", newValues.get("status")));
        } else {
            newValues.entrySet().removeIf(entry -> oldValues.remove(entry.getKey(), entry.getValue()));
            if (!oldValues.isEmpty()) {
                diff.put("before", oldValues);
            }
            if (!newValues.isEmpty()) {
                diff.put("after", newValues);
            }
        }
        auditService.appendRevision(spec.target(), key, operation, diff, CryptoUtils.encrypt(actor.toString()), protectedOrigin());
    }

    private static Map<String, Object> snapshot(RevisionSpec spec, Map<String, ?> values) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (values == null) {
            return result;
        }
        for (String field : spec.fields()) {
            if (!values.containsKey(field)) {
                continue;
            }
            Object value = values.get(field);
            if (value == null && "baseline_revision".equals(field)) {
                continue; // Request grants have no baseline revision.
            }
            boolean valid = switch (field) {
                case "status" -> value instanceof String status && (spec.target() == RevisionTarget.USERS
                        ? Set.of("PENDING_APPROVAL", "ACTIVE").contains(status)
                        : Set.of("REQUESTED", "APPROVED", "REJECTED").contains(status));
                case "role_name" -> value instanceof String role && ROLES.contains(role);
                case "privilege_code" -> value instanceof String code && validCode(code);
                case "origin" -> value instanceof String origin && Set.of("BASELINE", "REQUEST").contains(origin);
                case "revision", "baseline_revision" -> (value instanceof Integer || value instanceof Long)
                        && ((Number) value).longValue() > 0;
                default -> false;
            };
            if (!valid) {
                throw new IllegalArgumentException("Invalid RBAC audit field value");
            }
            result.put(field, value instanceof Number number ? number.longValue() : value);
        }
        return result;
    }

    private static boolean validKey(RevisionTarget target, String key) {
        if (key == null || key.length() > 179) {
            return false;
        }
        return switch (target) {
            case USERS, USER_ROLES, REQUESTS -> UUID_KEY.matcher(key).matches();
            case DEFAULT_POLICY -> "1".equals(key);
            case DEFAULT_PRIVILEGES -> validCode(key);
            case MEMBER_GRANTS, ROLE_PRIVILEGES -> {
                int slash = key.indexOf('/');
                yield slash > 0 && validCode(key.substring(slash + 1)) && (target == RevisionTarget.MEMBER_GRANTS
                        ? UUID_KEY.matcher(key.substring(0, slash)).matches() : ROLES.contains(key.substring(0, slash)));
            }
        };
    }

    private static boolean validCode(String code) {
        return code.length() <= 128 && CODE.matcher(code).matches();
    }

    private String protectedOrigin() {
        if (!(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes request)) {
            return null;
        }
        // Never read forwarding headers or the legacy MDC IP. Only a container-level trusted proxy
        // boundary may promote forwarded metadata to the servlet remote address.
        String remote = request.getRequest().getRemoteAddr();
        if (remote == null || !isIpLiteral(remote)) {
            return null;
        }
        try {
            byte[] address = InetAddress.getByName(remote).getAddress();
            Mac mac = Mac.getInstance(HMAC);
            mac.init(originKey);
            // A keyed fingerprint fits both IPv4 and IPv6 in the existing varchar(45).
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(address));
        } catch (UnknownHostException e) {
            return null;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not protect RBAC audit origin");
        }
    }

    private static boolean isIpLiteral(String address) {
        if (address.indexOf(':') >= 0) {
            return address.length() <= 45 && address.matches("[0-9a-fA-F:.]+");
        }
        String[] octets = address.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }
        for (String octet : octets) {
            if (!octet.matches("[0-9]{1,3}") || Integer.parseInt(octet) > 255) {
                return false;
            }
        }
        return true;
    }

    private record RevisionSpec(RevisionTarget target, Set<String> fields) { }
}
