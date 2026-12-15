package com.finflow.modules.rbac.controller;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.deser.std.StdDeserializer;
import com.finflow.modules.rbac.generated.api.RbacPolicyApi;
import com.finflow.modules.rbac.generated.dto.AssignRole;
import com.finflow.modules.rbac.generated.dto.DefaultPolicy;
import com.finflow.modules.rbac.generated.dto.FeatureLabel;
import com.finflow.modules.rbac.generated.dto.ReplaceDefaults;
import com.finflow.modules.rbac.generated.dto.RoleAssignment;
import com.finflow.modules.rbac.generated.dto.RoleName;
import com.finflow.modules.rbac.generated.dto.RoleSummary;
import com.finflow.modules.rbac.generated.dto.RoleTarget;
import com.finflow.modules.rbac.generated.dto.RoleTargetPage;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import com.finflow.modules.rbac.security.RbacReferenceResolver;
import com.finflow.modules.rbac.service.DefaultPolicyService;
import com.finflow.modules.rbac.service.RoleAssignmentService;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import static com.finflow.modules.rbac.security.RbacReferenceResolver.Purpose.ACCOUNT;
import static com.finflow.modules.rbac.service.DefaultPolicyService.DEFAULTS_WRITE;
import static com.finflow.modules.rbac.service.RoleAssignmentService.ROLE_WRITE;

@RestController
public class RbacPolicyController implements RbacPolicyApi {
    private final DefaultPolicyService defaults;
    private final RoleAssignmentService roles;
    private final RbacReferenceResolver references;
    private final RbacPrivilegeEvaluator privileges;

    public RbacPolicyController(DefaultPolicyService defaults, RoleAssignmentService roles,
                                RbacReferenceResolver references, RbacPrivilegeEvaluator privileges) {
        this.defaults = defaults;
        this.roles = roles;
        this.references = references;
        this.privileges = privileges;
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'RBAC:ROLE_READ')")
    public ResponseEntity<List<RoleSummary>> listBuiltinRoles() {
        return response(List.of(
                new RoleSummary(RoleName.SUPER_ADMIN, "Manages access policy, role assignments, and privilege reviews."),
                new RoleSummary(RoleName.ADMIN, "Reviews member privilege requests and reads the role catalog."),
                new RoleSummary(RoleName.END_USER, "Uses member features according to current privileges.")));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + DEFAULTS_WRITE + "')")
    public ResponseEntity<DefaultPolicy> getDefaultPrivileges() {
        return response(toDto(defaults.current()));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + DEFAULTS_WRITE + "')")
    public ResponseEntity<DefaultPolicy> replaceDefaultPrivileges(ReplaceDefaults request) {
        return response(toDto(defaults.replace(request.getExpectedRevision(), request.getPrivileges())));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + ROLE_WRITE + "')")
    public ResponseEntity<RoleTargetPage> listRoleTargets(Integer page, Integer size) {
        var targets = roles.targets(page, size);
        String sessionId = privileges.actor().getSessionId();
        Set<RoleName> choices = EnumSet.noneOf(RoleName.class);
        targets.allowedRoles().forEach(role -> choices.add(RoleName.valueOf(role)));
        var items = targets.page().items().stream().map(target -> new RoleTarget(
                references.encode(target.id(), ACCOUNT), RoleName.valueOf(target.role()),
                maskedLabel(sessionId, target.id()), choices)).toList();
        return response(new RoleTargetPage(page, targets.page().hasMore(), items));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, '" + ROLE_WRITE + "')")
    public ResponseEntity<RoleAssignment> assignAccountRole(String accountRef, AssignRole request) {
        UUID accountId = references.decode(accountRef, ACCOUNT);
        String role = roles.assign(accountId, request.getExpectedRole().name(), request.getRole().name());
        return response(new RoleAssignment(accountRef, RoleName.valueOf(role)));
    }

    private static DefaultPolicy toDto(DefaultPolicyService.Policy policy) {
        return new DefaultPolicy(policy.baseline().revision(), new TreeSet<>(policy.baseline().privileges()),
                new TreeSet<>(RbacAccessRepository.requiredDefaultPrivileges()), policy.eligible().stream()
                        .map(choice -> new FeatureLabel(choice.code(), choice.label())).toList());
    }

    private static String maskedLabel(String sessionId, UUID accountId) {
        // The identity projection has no PII. A per-session label distinguishes rows without exposing UUID fragments.
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(
                    ("rbac-role-target:" + sessionId + ":" + accountId).getBytes(StandardCharsets.UTF_8));
            return "Account •••• " + HexFormat.of().withUpperCase().formatHex(digest, 0, 4);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    private static <T> ResponseEntity<T> response(T body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore().cachePrivate()).body(body);
    }
}

@Configuration(proxyBeanMethods = false)
class RbacPolicyJsonConfiguration {
    @Bean
    Jackson2ObjectMapperBuilderCustomizer rbacPolicyJson() {
        return builder -> builder.mixIn(ReplaceDefaults.class, ReplaceDefaultsJson.class)
                .mixIn(AssignRole.class, AssignRoleJson.class);
    }

    @JsonDeserialize(using = ReplaceDefaultsDeserializer.class)
    interface ReplaceDefaultsJson {}

    @JsonDeserialize(using = AssignRoleDeserializer.class)
    interface AssignRoleJson {}

    // The generated Set would otherwise erase duplicates before validation; both command schemas are closed.
    static class ReplaceDefaultsDeserializer extends StdDeserializer<ReplaceDefaults> {
        ReplaceDefaultsDeserializer() {
            super(ReplaceDefaults.class);
        }

        @Override
        public ReplaceDefaults deserialize(JsonParser parser, DeserializationContext context) throws IOException {
            JsonNode body = parser.getCodec().readTree(parser);
            var revision = body.path("expectedRevision");
            var privileges = body.path("privileges");
            if (!body.isObject() || body.size() != 2 || !revision.isIntegralNumber() || !revision.canConvertToLong()
                    || !privileges.isArray()) {
                return context.reportInputMismatch(ReplaceDefaults.class, "Expected revision and privilege array");
            }
            Set<String> selected = new LinkedHashSet<>();
            for (var code : privileges) {
                if (!code.isTextual() || !selected.add(code.textValue())) {
                    return context.reportInputMismatch(ReplaceDefaults.class, "Expected unique privilege codes");
                }
            }
            return new ReplaceDefaults(revision.longValue(), selected);
        }
    }

    static class AssignRoleDeserializer extends StdDeserializer<AssignRole> {
        AssignRoleDeserializer() {
            super(AssignRole.class);
        }

        @Override
        public AssignRole deserialize(JsonParser parser, DeserializationContext context) throws IOException {
            JsonNode body = parser.getCodec().readTree(parser);
            if (body.isObject() && body.size() == 2 && body.path("expectedRole").isTextual() && body.path("role").isTextual()) {
                try {
                    return new AssignRole(RoleName.valueOf(body.get("expectedRole").textValue()),
                            RoleName.valueOf(body.get("role").textValue()));
                } catch (IllegalArgumentException invalidRole) {
                    return context.reportInputMismatch(AssignRole.class, "Expected built-in role names");
                }
            }
            return context.reportInputMismatch(AssignRole.class, "Expected current and destination role names");
        }
    }
}
