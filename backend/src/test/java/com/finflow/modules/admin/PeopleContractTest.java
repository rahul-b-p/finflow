package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class PeopleContractTest extends AdminFixtures {
    private static final String ACCOUNTS = "/api/v1/admin/accounts";
    private static final String READ = "ADMIN:ACCOUNT_READ";
    private static final Map<String, String> WRITES = Map.of(
            "suspend", "ADMIN:ACCOUNT_SUSPEND", "reinstate", "ADMIN:ACCOUNT_REINSTATE",
            "deletion", "ADMIN:ACCOUNT_DELETE");

    @Autowired private JdbcTemplate jdbc;
    @Autowired private StringRedisTemplate redis;

    @Test
    void everyWriteRequiresItsOwnLivePrivilegeAndDirectoryRead() throws Exception {
        var operator = superAdmin();
        var target = registerApplicant();
        approve(operator, target);
        var reviewer = signIn(provisionReviewer(operator));
        var member = signIn(target);
        var query = searchBody("REGISTERED_EMAIL", target.email(), 1);
        mvc.perform(post(ACCOUNTS + "/search").contentType(APPLICATION_JSON).content(query.toString()))
                .andExpect(status().isUnauthorized());
        problem(search(member, query), 403, "ACCESS_DENIED");

        String ref = onlyRef(ok(search(reviewer, query)));
        var active = ok(detail(reviewer, ref));
        for (String action : List.of("suspend", "reinstate", "deletion")) {
            // Test reinstatement on a suspended account, not on a state that could mask a missing gate.
            if (action.equals("reinstate")) {
                var ownerRef = onlyRef(ok(search(operator, query)));
                var ownerDetail = ok(detail(operator, ownerRef));
                ok(write(operator, ownerRef, "suspend", change(ownerDetail, true)));
            }
            var reviewed = ok(detail(reviewer, ref));
            String capability = action.equals("deletion") ? "DELETE" : action.toUpperCase(Locale.ROOT);
            assertThat(reviewed.path("actions").isArray()).isTrue();
            assertThat(reviewed.path("actions")).extracting(JsonNode::asText).contains(capability);
            var body = change(reviewed, true);
            try {
                removePrivilege(WRITES.get(action));
                assertThat(ok(detail(reviewer, ref)).path("actions"))
                        .extracting(JsonNode::asText).doesNotContain(capability);
                problem(write(reviewer, ref, action, body), 403, "ACCESS_DENIED");
            } finally {
                restorePrivilege(WRITES.get(action));
            }
            try {
                removePrivilege(READ);
                problem(search(reviewer, query), 403, "ACCESS_DENIED");
                problem(detail(reviewer, ref), 403, "ACCESS_DENIED");
                problem(write(reviewer, ref, action, body), 403, "ACCESS_DENIED");
            } finally {
                restorePrivilege(READ);
            }
            var unchanged = ok(detail(reviewer, ref));
            assertThat(unchanged.path("revision")).isEqualTo(reviewed.path("revision"));
            assertThat(unchanged.path("status")).isEqualTo(reviewed.path("status"));
            if (action.equals("reinstate")) ok(write(reviewer, ref, action, body));
        }
        assertThat(active.path("role").asText()).isEqualTo("END_USER");
    }

    @Test
    void directoryPaginatesMatchesInStableOrderAndBindsCursorToNormalizedSearchAndSession() throws Exception {
        var owner = superAdmin();
        var other = superAdmin();
        var one = registerApplicant("Asterland", "Alfa");
        registerApplicant("Unrelated", "Bystander");
        var two = registerApplicant("Asterland", "Bravo");
        approve(owner, one);
        approve(owner, two);

        var query = searchBody("DISPLAY_NAME", "terLAND", 1);
        var first = ok(search(owner, query));
        var firstRow = onlyItem(first);
        String cursor = text(first, "nextCursor");
        var second = ok(search(owner, searchBody("DISPLAY_NAME", "terland", 1).put("cursor", cursor)));
        var secondRow = onlyItem(second);
        assertThat(List.of(text(firstRow, "displayName"), text(secondRow, "displayName")))
                .containsExactlyInAnyOrder("Asterland Alfa", "Asterland Bravo");
        assertThat(second.hasNonNull("nextCursor")).isFalse();
        var whole = ok(search(owner, searchBody("DISPLAY_NAME", "terland", 2))).path("items");
        assertThat(whole.size()).isEqualTo(2);
        assertThat(whole.get(0).path("displayName")).isEqualTo(firstRow.path("displayName"));
        assertThat(whole.get(1).path("displayName")).isEqualTo(secondRow.path("displayName"));

        var emailPage = ok(search(owner, searchBody("REGISTERED_EMAIL", one.email().toUpperCase(Locale.ROOT), 1)));
        assertThat(text(onlyItem(emailPage), "displayName")).isEqualTo("Asterland Alfa");
        assertThat(onlyItem(emailPage).toString()).doesNotContain(one.email(), one.id().toString());
        assertThat(ok(search(owner, searchBody("REGISTERED_EMAIL", one.email().substring(1), 1)))
                .path("items").size()).isZero();
        assertThat(ok(search(owner, json.createObjectNode())).path("items").size()).isGreaterThanOrEqualTo(2);

        String mismatch = "different-synthetic-query";
        problem(search(owner, searchBody("DISPLAY_NAME", mismatch, 1).put("cursor", cursor)), 400, "VALIDATION_FAILED")
                .andExpect(content().string(not(containsString(mismatch))))
                .andExpect(content().string(not(containsString(cursor))));
        problem(search(other, query.deepCopy().put("cursor", cursor)), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(cursor))));
        problem(search(owner, query.deepCopy().put("size", 101)), 400, "VALIDATION_FAILED");
        problem(search(owner, json.createObjectNode().put("term", mismatch)), 400, "VALIDATION_FAILED")
                .andExpect(content().string(not(containsString(mismatch))));
    }

    @Test
    void referencesAreOpaquePurposeScopedAndUnusableOnceTheirSessionExpires() throws Exception {
        var owner = superAdmin();
        var foreign = superAdmin();
        var target = registerApplicant();
        approve(owner, target);
        var query = searchBody("REGISTERED_EMAIL", target.email(), 1);
        String ref = onlyRef(ok(search(owner, query)));
        assertThat(ref).doesNotContain(target.id().toString());
        var reviewed = ok(detail(owner, ref));
        var page = ok(search(owner, json.createObjectNode().put("size", 1)));
        String cursor = text(page, "nextCursor");
        problem(detail(owner, cursor), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(cursor))));
        problem(write(foreign, ref, "deletion", change(reviewed, true)), 449, "ID_DECRYPTION_FAILED")
                .andExpect(content().string(not(containsString(ref))));
        assertThat(ok(detail(owner, ref)).path("status").asText()).isEqualTo("ACTIVE");

        // Expire only the fixture's Redis session, leaving its bearer token otherwise valid.
        assertThat(redis.expireAt("auth:session:" + owner.id(), Date.from(Instant.now().minusSeconds(1)))).isTrue();
        detail(owner, ref).andExpect(status().isUnauthorized());
        search(owner, json.createObjectNode().put("size", 1).put("cursor", cursor)).andExpect(status().isUnauthorized());
        var fresh = superAdmin();
        problem(detail(fresh, ref), 449, "ID_DECRYPTION_FAILED");
        problem(search(fresh, json.createObjectNode().put("size", 1).put("cursor", cursor)), 449, "ID_DECRYPTION_FAILED");
        assertThat(ok(detail(fresh, onlyRef(ok(search(fresh, query))))).path("status").asText()).isEqualTo("ACTIVE");
    }

    @Test
    void deletionRequiresExplicitConfirmationAndTheReviewedRevision() throws Exception {
        var operator = superAdmin();
        var target = registerApplicant();
        approve(operator, target);
        var query = searchBody("REGISTERED_EMAIL", target.email(), 1);
        String ref = onlyRef(ok(search(operator, query)));
        var reviewed = ok(detail(operator, ref));
        var unconfirmed = change(reviewed, false);
        problem(write(operator, ref, "deletion", unconfirmed), 400, "VALIDATION_FAILED");
        unconfirmed.remove("confirmed");
        problem(write(operator, ref, "deletion", unconfirmed), 400, "VALIDATION_FAILED");
        problem(write(operator, ref, "deletion", json.createObjectNode().put("confirmed", true)), 400, "VALIDATION_FAILED");
        assertThat(ok(detail(operator, ref)).path("revision")).isEqualTo(reviewed.path("revision"));
        var suspended = ok(write(operator, ref, "suspend", change(reviewed, true)));
        assertThat(text(suspended, "status")).isEqualTo("SUSPENDED");
        assertThat(text(suspended, "revision")).isNotEqualTo(text(reviewed, "revision"));
        for (String action : List.of("suspend", "reinstate", "deletion")) {
            problem(write(operator, ref, action, change(reviewed, true)), 409, "STALE_REVISION");
        }
        var noOp = ok(write(operator, ref, "suspend", change(suspended, true)));
        assertThat(text(noOp, "revision")).isEqualTo(text(suspended, "revision"));
        assertThat(text(noOp, "status")).isEqualTo("SUSPENDED");
        write(operator, ref, "deletion", change(suspended, true)).andExpect(status().isNoContent())
                .andExpect(content().string(""));
        problem(detail(operator, ref), 404, "RESOURCE_NOT_FOUND").andExpect(content().string(not(containsString(ref))));
        assertThat(ok(search(operator, query)).path("items").size()).isZero();
    }

    @Test
    void aReviewerCannotMutateAnAdministrativeTargetAndAnOperatorCannotSuspendOrDeleteThemself() throws Exception {
        var operator = superAdmin();
        var reviewer = signIn(provisionReviewer(operator));
        var query = searchBody("REGISTERED_EMAIL", ADMIN_EMAIL, 1);
        String foreignRef = onlyRef(ok(search(reviewer, query)));
        var foreign = ok(detail(reviewer, foreignRef));
        for (String action : List.of("suspend", "reinstate", "deletion")) {
            problem(write(reviewer, foreignRef, action, change(foreign, true)), 403, "ACCESS_DENIED");
        }
        String selfRef = onlyRef(ok(search(operator, query)));
        var self = ok(detail(operator, selfRef));
        for (String action : List.of("suspend", "deletion")) {
            problem(write(operator, selfRef, action, change(self, true)), 403, "ACCESS_DENIED");
        }
        assertThat(ok(detail(operator, selfRef)).path("revision")).isEqualTo(self.path("revision"));
    }

    private void removePrivilege(String code) {
        assertThat(jdbc.update("DELETE FROM rbac_role_privileges WHERE role_name = 'ADMIN' AND privilege_code = ?", code))
                .isEqualTo(1);
    }

    private void restorePrivilege(String code) {
        jdbc.update("INSERT INTO rbac_role_privileges (role_name, privilege_code) VALUES ('ADMIN', ?)", code);
    }

    private ObjectNode searchBody(String mode, String term, int size) {
        return json.createObjectNode().put("mode", mode).put("term", term).put("size", size);
    }

    private ResultActions search(Session actor, ObjectNode query) throws Exception {
        return mvc.perform(post(ACCOUNTS + "/search").header(AUTHORIZATION, actor.authorization())
                .contentType(APPLICATION_JSON).content(query.toString()));
    }

    private ResultActions detail(Session actor, String ref) throws Exception {
        return mvc.perform(get(ACCOUNTS + "/{ref}", ref).header(AUTHORIZATION, actor.authorization()));
    }

    private ResultActions write(Session actor, String ref, String action, ObjectNode body) throws Exception {
        var payload = body.deepCopy();
        if (!action.equals("deletion")) payload.remove("confirmed");
        return mvc.perform(post(ACCOUNTS + "/{ref}/" + action, ref).header(AUTHORIZATION, actor.authorization())
                .contentType(APPLICATION_JSON).content(payload.toString()));
    }

    private ObjectNode change(JsonNode reviewed, boolean confirmed) {
        return json.createObjectNode().put("expectedRevision", text(reviewed, "revision")).put("confirmed", confirmed);
    }

    private JsonNode ok(ResultActions result) throws Exception {
        return json.readTree(result.andExpect(status().isOk()).andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store")))
                .andReturn().getResponse().getContentAsByteArray());
    }

    private ResultActions problem(ResultActions result, int httpStatus, String code) throws Exception {
        return result.andExpect(status().is(httpStatus))
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.title").isNotEmpty()).andExpect(jsonPath("$.status").value(httpStatus))
                .andExpect(jsonPath("$.errorCode").value(code))
                .andExpect(header().string(CACHE_CONTROL, containsString("no-store")));
    }

    private static JsonNode onlyItem(JsonNode page) {
        var items = page.path("items");
        assertThat(items.isArray()).isTrue();
        assertThat(items.size()).isEqualTo(1);
        return items.get(0);
    }

    private static String onlyRef(JsonNode page) {
        return text(onlyItem(page), "accountRef");
    }

    private static String text(JsonNode object, String field) {
        assertThat(object.path(field).isTextual()).as(field).isTrue();
        return object.path(field).asText();
    }
}
