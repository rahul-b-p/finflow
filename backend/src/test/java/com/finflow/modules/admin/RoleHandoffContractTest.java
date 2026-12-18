package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class RoleHandoffContractTest extends AdminFixtures {
    private static final String ACCOUNTS = "/api/v1/admin/accounts";
    private static final String REGISTRATIONS = "/api/v1/admin/registrations";
    private static final String RBAC = "/api/v1/rbac";

    @Autowired private JdbcTemplate jdbc;
    @Autowired private RbacAccessRepository access;

    @Test
    void accountDetailExposesRbacTargetRefOnlyWhenEligibleAndRejectsWrongPurposeAdminRefs() throws Exception {
        var superAdmin = superAdmin();
        var reviewer = signIn(provisionReviewer(superAdmin));
        var member = registerApplicant();
        approve(superAdmin, member);

        String reviewerRef = searchAccountRef(reviewer, member.email());
        var reviewerView = ok(mvc.perform(get(ACCOUNTS + "/{ref}", reviewerRef)
                .header(AUTHORIZATION, reviewer.authorization())));
        assertThat(reviewerView.path("actions")).extracting(JsonNode::asText).doesNotContain("EDIT_ROLE");
        assertThat(reviewerView.hasNonNull("roleTargetRef")).isFalse();

        String adminAccountRef = searchAccountRef(superAdmin, member.email());
        var adminView = ok(mvc.perform(get(ACCOUNTS + "/{ref}", adminAccountRef)
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(adminView.path("actions")).extracting(JsonNode::asText).contains("EDIT_ROLE");
        String roleTargetRef = adminView.path("roleTargetRef").asText();
        assertThat(roleTargetRef).isNotBlank().isNotEqualTo(adminAccountRef).doesNotContain(member.id().toString());

        // Passing the Admin accountRef directly to the RBAC role endpoint fails purpose verification.
        mvc.perform(put(RBAC + "/role-targets/{ref}/role", adminAccountRef)
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("expectedRole", "END_USER", "role", "ADMIN"))))
                .andExpect(status().is(449))
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("ID_DECRYPTION_FAILED"))
                .andExpect(content().string(not(containsString(adminAccountRef))));

        // Using the RBAC-issued roleTargetRef succeeds through the authoritative RBAC endpoint.
        mvc.perform(put(RBAC + "/role-targets/{ref}/role", roleTargetRef)
                        .header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("expectedRole", "END_USER", "role", "ADMIN"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ADMIN"));

        var afterRoleChange = ok(mvc.perform(get(ACCOUNTS + "/{ref}", adminAccountRef)
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(afterRoleChange.path("role").asText()).isEqualTo("ADMIN");
        assertThat(afterRoleChange.path("revision").asText()).isNotEqualTo(adminView.path("revision").asText());

        // Self-target and suspended accounts must never expose EDIT_ROLE or roleTargetRef.
        String selfRef = searchAccountRef(superAdmin, ADMIN_EMAIL);
        var selfView = ok(mvc.perform(get(ACCOUNTS + "/{ref}", selfRef)
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(selfView.path("actions")).extracting(JsonNode::asText).doesNotContain("EDIT_ROLE");
        assertThat(selfView.hasNonNull("roleTargetRef")).isFalse();

        ok(mvc.perform(post(ACCOUNTS + "/{ref}/suspend", adminAccountRef)
                .header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("expectedRevision", afterRoleChange.path("revision").asText())))));
        var suspendedView = ok(mvc.perform(get(ACCOUNTS + "/{ref}", adminAccountRef)
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(suspendedView.path("actions")).extracting(JsonNode::asText).doesNotContain("EDIT_ROLE");
        assertThat(suspendedView.hasNonNull("roleTargetRef")).isFalse();
    }

    @Test
    void separatesPrivilegeAndRegistrationQueuesEnforcesDefaultEditorDenialAndKeepsFutureDefaultsOnly() throws Exception {
        var superAdmin = superAdmin();
        var reviewer = signIn(provisionReviewer(superAdmin));
        var memberAccount = registerApplicant();
        approve(superAdmin, memberAccount);
        var member = signIn(memberAccount);
        var pendingApplicant = registerApplicant();

        // Member submits a privilege request; reviewer checks both queues without mixing items.
        mvc.perform(post(RBAC + "/me/requests")
                        .header(AUTHORIZATION, member.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("privilege", "RBAC:FEATURE_READ", "reason", "Non-requestable baseline"))))
                .andExpect(status().isBadRequest());
        jdbc.update("ALTER TABLE rbac_privileges DISABLE TRIGGER rbac_catalog_migration_only");
        jdbc.update("INSERT INTO rbac_privileges (code, label, default_eligible, requestable) VALUES ('SERVICE:READ', 'View services', true, true)");
        jdbc.update("ALTER TABLE rbac_privileges ENABLE ALWAYS TRIGGER rbac_catalog_migration_only");
        mvc.perform(post(RBAC + "/me/requests")
                        .header(AUTHORIZATION, member.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("privilege", "SERVICE:READ", "reason", "Need catalog access"))))
                .andExpect(status().isCreated());

        var privilegeQueue = ok(mvc.perform(get(RBAC + "/requests").header(AUTHORIZATION, reviewer.authorization())));
        assertThat(privilegeQueue.path("items")).hasSize(1);
        var registrationQueue = ok(mvc.perform(get(REGISTRATIONS).header(AUTHORIZATION, reviewer.authorization())));
        assertThat(registrationQueue.path("items")).hasSize(1);
        assertThat(registrationQueue.path("items").get(0).path("registrationRef").asText())
                .isNotEqualTo(privilegeQueue.path("items").get(0).path("requestRef").asText());

        // Reviewer has RBAC:REQUEST_REVIEW and RBAC:ROLE_READ, not defaults or role-write privileges.
        mvc.perform(get(RBAC + "/roles").header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isOk());
        mvc.perform(get(RBAC + "/defaults").header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isForbidden());
        mvc.perform(put(RBAC + "/defaults").header(AUTHORIZATION, reviewer.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("expectedRevision", 1,
                                "privileges", List.of("RBAC:FEATURE_READ", "RBAC:REQUEST_CREATE", "SERVICE:READ")))))
                .andExpect(status().isForbidden());
        mvc.perform(get(RBAC + "/role-targets").header(AUTHORIZATION, reviewer.authorization())).andExpect(status().isForbidden());

        // Policy manager updates defaults: existing member stays unchanged, newly approved applicant gets updated baseline.
        var defaults = ok(mvc.perform(get(RBAC + "/defaults").header(AUTHORIZATION, superAdmin.authorization())));
        mvc.perform(put(RBAC + "/defaults").header(AUTHORIZATION, superAdmin.authorization())
                        .contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("expectedRevision", defaults.path("revision").asLong(),
                                "privileges", List.of("RBAC:FEATURE_READ", "RBAC:REQUEST_CREATE", "SERVICE:READ")))))
                .andExpect(status().isOk());

        assertThat(access.listMemberGrants(memberAccount.id()))
                .extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .doesNotContain("SERVICE:READ");

        approve(superAdmin, pendingApplicant);
        assertThat(access.listMemberGrants(pendingApplicant.id()))
                .extracting(RbacAccessRepository.MemberGrant::privilegeCode)
                .containsExactlyInAnyOrder("RBAC:FEATURE_READ", "RBAC:REQUEST_CREATE", "SERVICE:READ");
    }

    private String searchAccountRef(Session actor, String email) throws Exception {
        var page = ok(mvc.perform(post(ACCOUNTS + "/search")
                .header(AUTHORIZATION, actor.authorization())
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("mode", "REGISTERED_EMAIL", "term", email)))));
        assertThat(page.path("items")).hasSize(1);
        return page.path("items").get(0).path("accountRef").asText();
    }

    private JsonNode ok(ResultActions result) throws Exception {
        return json.readTree(result.andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray());
    }
}
