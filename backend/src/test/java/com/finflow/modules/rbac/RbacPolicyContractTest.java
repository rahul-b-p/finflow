package com.finflow.modules.rbac;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.security.IdObfuscationService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.UUID;

import static com.finflow.modules.rbac.MyAccessContractTest.account;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
class RbacPolicyContractTest extends RbacTestSupport {
    static final String ROLES = "/api/v1/rbac/roles";
    static final String DEFAULTS = "/api/v1/rbac/defaults";
    static final String TARGETS = "/api/v1/rbac/role-targets";
    static final String FEATURE = "RBAC:FEATURE_READ";
    static final String REQUEST = "RBAC:REQUEST_CREATE";
    static final String MINIMUM = "\"RBAC:FEATURE_READ\",\"RBAC:REQUEST_CREATE\"";

    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private IdObfuscationService ids;
    @Autowired private ObjectMapper json;

    @Test
    void roleReadIsIndependentOfPolicyWriteAndTokenRole() throws Exception {
        var reviewer = actor("review-only", "ADMIN", "SUPER_ADMIN");
        mvc.perform(get(ROLES)).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.errorCode").value("INVALID_CREDENTIALS"));
        mvc.perform(get(DEFAULTS)).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.errorCode").value("INVALID_CREDENTIALS"));
        mvc.perform(get(TARGETS)).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.errorCode").value("INVALID_CREDENTIALS"));
        mvc.perform(get(ROLES).header(AUTHORIZATION, reviewer.authorization()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].role", containsInAnyOrder("END_USER", "ADMIN", "SUPER_ADMIN")));
        for (String path : List.of(DEFAULTS, TARGETS)) {
            mvc.perform(get(path).header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isForbidden());
        }
        mvc.perform(put(DEFAULTS).header(AUTHORIZATION, reviewer.authorization()).contentType(APPLICATION_JSON)
                        .content(defaults(1, MINIMUM))).andExpect(status().isForbidden());
        mvc.perform(put(rolePath("invalid")).header(AUTHORIZATION, reviewer.authorization()).contentType(APPLICATION_JSON)
                        .content(role("END_USER", "ADMIN"))).andExpect(status().isForbidden());
        var member = actor("catalog-denied", "END_USER", "SUPER_ADMIN");
        mvc.perform(get(ROLES).header(AUTHORIZATION, member.authorization())).andExpect(status().isForbidden());
    }

    @Test
    void defaultsRequireAnExactEligibleUniqueSetAndCurrentRevision() throws Exception {
        var actor = actor("defaults", "SUPER_ADMIN", "END_USER");
        mvc.perform(get(DEFAULTS).header(AUTHORIZATION, actor.authorization()))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store, private"))
                .andExpect(jsonPath("$.revision").value(1))
                .andExpect(jsonPath("$.selected", containsInAnyOrder(FEATURE, REQUEST)))
                .andExpect(jsonPath("$.requiredPrivileges", containsInAnyOrder(FEATURE, REQUEST)))
                .andExpect(jsonPath("$.eligible[*].privilege", containsInAnyOrder(FEATURE, REQUEST)));
        for (String invalid : List.of(defaults(1, "\"RBAC:FEATURE_READ\""), defaults(1, MINIMUM + ",\"RBAC:ROLE_WRITE\""),
                defaults(1, MINIMUM + ",\"TEST:UNKNOWN\""), defaults(1, MINIMUM + ",\"RBAC:FEATURE_READ\""),
                "{\"privileges\":[" + MINIMUM + "]}", defaults(1, MINIMUM).replace("}", ",\"extra\":true}"))) {
            mvc.perform(put(DEFAULTS).header(AUTHORIZATION, actor.authorization()).contentType(APPLICATION_JSON)
                    .content(invalid)).andExpect(status().isBadRequest()).andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));
        }
        mvc.perform(put(DEFAULTS).header(AUTHORIZATION, actor.authorization()).contentType(APPLICATION_JSON)
                        .content(defaults(2, MINIMUM)))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.errorCode").value("RBAC_POLICY_CHANGED"));
        mvc.perform(put(DEFAULTS).header(AUTHORIZATION, actor.authorization()).contentType(APPLICATION_JSON)
                        .content(defaults(1, MINIMUM))).andExpect(status().isOk()).andExpect(jsonPath("$.revision").value(1));
    }

    @Test
    void pickerExposesOnlyNarrowScopedTargetsAndAssignmentUsesPurposeAndExpectedRole() throws Exception {
        // Give ADMIN only ordinary role-write (not elevated); a token claiming SUPER_ADMIN must not broaden it.
        jdbc.update("INSERT INTO rbac_role_privileges VALUES ('ADMIN', 'RBAC:ROLE_WRITE')");
        try {
            UUID actorId = account(jdbc, "picker-actor@rbac.test", "ACTIVE", "ADMIN");
            UUID target = account(jdbc, "picker-target@rbac.test", "ACTIVE", "END_USER");
            UUID inactive = account(jdbc, "picker-inactive@rbac.test", "SUSPENDED", "END_USER");
            UUID elevated = account(jdbc, "picker-elevated@rbac.test", "ACTIVE", "SUPER_ADMIN");
            var actor = bearer(actorId, "picker-actor@rbac.test", List.of("SUPER_ADMIN"));
            String page = mvc.perform(get(TARGETS).header(AUTHORIZATION, actor.authorization()).param("size", "100"))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.page").value(0)).andReturn().getResponse().getContentAsString();
            assertThat(page).doesNotContain(target.toString(), actorId.toString(), inactive.toString(), elevated.toString(),
                    "@rbac.test", "SUPER_ADMIN");
            String ref = null;
            for (var item : json.readTree(page).path("items")) {
                assertThat(item.size()).isEqualTo(4);
                assertThat(item.path("accountLabel").asText()).isNotBlank();
                String candidate = item.path("accountRef").asText();
                UUID decoded = ids.deobfuscateScoped(candidate, actor.sessionEncryptionKey(), "finflow:rbac:account:v1");
                assertThat(decoded).isNotIn(actorId, inactive, elevated);
                if (target.equals(decoded)) ref = candidate;
            }
            assertThat(ref).isNotNull();
            mvc.perform(put(rolePath(ref)).header(AUTHORIZATION, actor.authorization()).contentType(APPLICATION_JSON)
                            .content("{\"role\":\"ADMIN\"}"))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));
            for (UUID hidden : List.of(inactive, UUID.randomUUID())) {
                assign(actor, ref(actor, hidden, "account"), "END_USER", "ADMIN")
                        .andExpect(status().isNotFound()).andExpect(jsonPath("$.errorCode").value("RESOURCE_NOT_FOUND"));
            }
            assign(actor, ref(actor, target, "request"), "END_USER", "ADMIN")
                    .andExpect(status().is(449)).andExpect(jsonPath("$.errorCode").value("ID_DECRYPTION_FAILED"));
            assign(actor, ref, "ADMIN", "END_USER")
                    .andExpect(status().isConflict()).andExpect(jsonPath("$.errorCode").value("RBAC_ROLE_CHANGED"));
            assign(actor, ref, "END_USER", "SUPER_ADMIN").andExpect(status().isForbidden());
            assign(actor, ref(actor, elevated, "account"), "SUPER_ADMIN", "ADMIN").andExpect(status().isForbidden());
            assign(actor, ref(actor, actorId, "account"), "ADMIN", "END_USER").andExpect(status().isForbidden());
            assign(actor, ref, "END_USER", "ADMIN").andExpect(status().isOk())
                    .andExpect(jsonPath("$.role").value("ADMIN")).andExpect(jsonPath("$.accountRef").value(ref));
        } finally {
            jdbc.update("DELETE FROM rbac_role_privileges WHERE role_name = 'ADMIN' AND privilege_code = 'RBAC:ROLE_WRITE'");
        }
    }

    private org.springframework.test.web.servlet.ResultActions assign(Bearer actor, String reference, String expected, String role)
            throws Exception {
        return mvc.perform(put(rolePath(reference)).header(AUTHORIZATION, actor.authorization()).contentType(APPLICATION_JSON)
                .content(role(expected, role)));
    }

    private Bearer actor(String name, String liveRole, String snapshot) {
        String email = name + "@rbac.test";
        return bearer(account(jdbc, email, "ACTIVE", liveRole), email, List.of(snapshot));
    }

    private String ref(Bearer actor, UUID target, String purpose) {
        return ids.obfuscateScoped(target, actor.sessionEncryptionKey(), "finflow:rbac:" + purpose + ":v1");
    }

    static String rolePath(String reference) {
        return TARGETS + "/" + reference + "/role";
    }

    static String defaults(long revision, String privileges) {
        return "{\"expectedRevision\":" + revision + ",\"privileges\":[" + privileges + "]}";
    }

    static String role(String expected, String destination) {
        return "{\"expectedRole\":\"" + expected + "\",\"role\":\"" + destination + "\"}";
    }
}
