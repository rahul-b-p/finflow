package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.finflow.modules.auth.service.GoogleProfileFixture;
import com.finflow.modules.auth.service.PasswordResetEmailPort;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import jakarta.servlet.http.Cookie;
import org.apache.commons.codec.digest.DigestUtils;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.LOCATION;
import static org.springframework.http.HttpHeaders.SET_COOKIE;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@Import(GoogleProfileFixture.class)
class AccountLifecycleIntegrationTest extends AdminFixtures {
    private static final String ACCOUNTS = "/api/v1/admin/accounts";
    private static final String RBAC = "/api/v1/rbac";
    private static final String GOOGLE = AUTH + "/oauth2/google";

    @Autowired private JdbcTemplate jdbc;
    @Autowired private StringRedisTemplate redis;
    @Autowired private RbacAccessRepository access;
    @Autowired private GoogleProfileFixture google;
    @MockBean private PasswordResetEmailPort mail;

    @Test
    void concurrentDemotionAndSuspensionCannotRemoveBothActiveSuperAdmins() throws Exception {
        var first = superAdmin();
        var secondAccount = activeMember(first);
        assertThat(assignRole(first, secondAccount, "END_USER", "SUPER_ADMIN")).isEqualTo("SUPER_ADMIN");
        var second = signIn(secondAccount);
        assertThat(activeSuperAdmins()).isEqualTo(2);
        var roleTargets = read(mvc.perform(get(RBAC + "/role-targets").header(AUTHORIZATION, first.authorization())), 200)
                .path("items");
        assertThat(roleTargets).hasSize(1);
        assertThat(roleTargets.get(0).path("role").asText()).isEqualTo("SUPER_ADMIN");
        String demotionRef = requiredText(roleTargets.get(0), "accountRef");
        var suspension = review(second, ADMIN_EMAIL);

        var start = new CyclicBarrier(2);
        var workers = Executors.newFixedThreadPool(2);
        int demotionStatus;
        int suspensionStatus;
        try {
            var demote = workers.submit(() -> {
                start.await(10, TimeUnit.SECONDS);
                return mvc.perform(put(RBAC + "/role-targets/{ref}/role", demotionRef)
                                .header(AUTHORIZATION, first.authorization()).contentType(APPLICATION_JSON)
                                .content(json.writeValueAsBytes(Map.of("expectedRole", "SUPER_ADMIN", "role", "ADMIN"))))
                        .andReturn().getResponse().getStatus();
            });
            var suspend = workers.submit(() -> {
                start.await(10, TimeUnit.SECONDS);
                return change(second, suspension, "suspend").andReturn().getResponse().getStatus();
            });
            demotionStatus = demote.get(20, TimeUnit.SECONDS);
            suspensionStatus = suspend.get(20, TimeUnit.SECONDS);
        } finally {
            workers.shutdownNow();
            workers.awaitTermination(10, TimeUnit.SECONDS);
        }

        assertThat(activeSuperAdmins()).isEqualTo(1);
        if (demotionStatus == 200) {
            assertThat(suspensionStatus).isIn(401, 403, 409);
            assertThat(accountStatus(secondAccount)).isEqualTo("ACTIVE");
            assertThat(jdbc.queryForObject("SELECT role_name FROM user_roles WHERE user_id = ?",
                    String.class, secondAccount.id())).isEqualTo("ADMIN");
        } else {
            assertThat(demotionStatus).isIn(401, 403, 409);
            assertThat(suspensionStatus).isEqualTo(200);
            assertThat(accountStatus(secondAccount)).isEqualTo("ACTIVE");
            assertThat(jdbc.queryForObject("SELECT role_name FROM user_roles WHERE user_id = ?",
                    String.class, secondAccount.id())).isEqualTo("SUPER_ADMIN");
        }
    }

    @Test
    void deletionConfirmationConflictsAfterRoleAndStatusChangesEvenWhenStatusReturnsToActive() throws Exception {
        var operator = superAdmin();
        var target = activeMember(operator);
        var original = review(operator, target.email());
        assertThat(assignRole(operator, target, "END_USER", "ADMIN")).isEqualTo("ADMIN");
        stale(change(operator, original, "deletion"));
        var promoted = review(operator, target.email());
        assertThat(promoted.revision()).isNotEqualTo(original.revision());
        assertThat(promoted.role()).isEqualTo("ADMIN");
        assertThat(promoted.status()).isEqualTo("ACTIVE");

        assertThat(detail(read(change(operator, promoted, "suspend"), 200)).status()).isEqualTo("SUSPENDED");
        var suspended = review(operator, target.email());
        assertThat(detail(read(change(operator, suspended, "reinstate"), 200)).status()).isEqualTo("ACTIVE");
        stale(change(operator, promoted, "deletion"));
        var fresh = review(operator, target.email());
        assertThat(fresh.revision()).isNotIn(original.revision(), promoted.revision(), suspended.revision());
        assertThat(fresh.status()).isEqualTo("ACTIVE");
        change(operator, fresh, "deletion").andExpect(status().isNoContent());
        assertThat(accountStatus(target)).isEqualTo("DELETED");
    }

    @Test
    void postgresAuditFailureRollsBackAccountRevisionGrantsAndDoesNotInvalidateTheSession() throws Exception {
        var operator = superAdmin();
        var target = activeMember(operator);
        var member = signIn(target);
        var before = review(operator, target.email());
        var grants = access.listMemberGrants(target.id());
        int revisions = accountAuditCount(target);
        jdbc.execute("""
                CREATE FUNCTION fail_account_audit() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'injected account audit failure';
                END;
                $$
                """);
        jdbc.execute("""
                CREATE TRIGGER fail_account_audit BEFORE INSERT ON users_aud
                FOR EACH ROW EXECUTE FUNCTION fail_account_audit()
                """);
        try {
            change(operator, before, "suspend").andExpect(status().isServiceUnavailable())
                    .andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                    .andExpect(jsonPath("$.errorCode").value("ADMIN_UNAVAILABLE"));
        } finally {
            jdbc.execute("DROP TRIGGER fail_account_audit ON users_aud");
            jdbc.execute("DROP FUNCTION fail_account_audit()");
        }
        var after = review(operator, target.email());
        assertThat(after.revision()).isEqualTo(before.revision());
        assertThat(accountStatus(target)).isEqualTo("ACTIVE");
        assertThat(accountAuditCount(target)).isEqualTo(revisions);
        assertThat(access.listMemberGrants(target.id())).containsExactlyInAnyOrderElementsOf(grants);
        admitted(member.authorization()).andExpect(status().isOk());
        refresh(member.refreshToken()).andExpect(status().isOk());

        assertThat(detail(read(change(operator, after, "suspend"), 200)).status()).isEqualTo("SUSPENDED");
        assertThat(accountStatus(target)).isEqualTo("SUSPENDED");
        assertThat(accountAuditCount(target)).isEqualTo(revisions + 1);
    }

    @Test
    void suspensionAndReinstatementNeverReviveBearerRegularRefreshOrGraceReplay() throws Exception {
        var operator = superAdmin();
        var target = activeMember(operator);
        var first = signIn(target);
        var second = signIn(target);
        assertThat(first.id()).isNotEqualTo(second.id());
        var grants = access.listMemberGrants(target.id());
        admitted(first.authorization()).andExpect(status().isOk());
        admitted(second.authorization()).andExpect(status().isOk());

        var rotated = read(refresh(first.refreshToken()), 200);
        String replacement = requiredText(rotated, "refreshToken");
        String rotatedBearer = "Bearer " + requiredText(rotated, "accessToken");
        assertThat(replacement.equals(first.refreshToken())).as("rotation issues a replacement").isFalse();
        var replay = read(refresh(first.refreshToken()), 200);
        assertThat(replay.equals(rotated)).as("grace replay returns the same credentials").isTrue();
        admitted(rotatedBearer).andExpect(status().isOk());
        // Eliminate natural grace expiry as an explanation for rejection during the lifecycle transitions.
        String graceKey = "auth:refresh:grace:" + DigestUtils.sha256Hex(first.refreshToken());
        assertThat(redis.expire(graceKey, Duration.ofMinutes(2))).isTrue();

        var reviewed = review(operator, target.email());
        assertThat(detail(read(change(operator, reviewed, "suspend"), 200)).status()).isEqualTo("SUSPENDED");
        noSession(login(target).andExpect(status().isForbidden()));
        assertOldCredentialsDenied(first, second, rotatedBearer, replacement);
        var suspended = review(operator, target.email());
        assertThat(detail(read(change(operator, suspended, "reinstate"), 200)).status()).isEqualTo("ACTIVE");
        assertThat(access.listMemberGrants(target.id())).containsExactlyInAnyOrderElementsOf(grants);
        var fresh = signIn(target);
        assertThat(fresh.id()).isNotIn(first.id(), second.id());
        assertOldCredentialsDenied(first, second, rotatedBearer, replacement);
        admitted(fresh.authorization()).andExpect(status().isOk());
        refresh(fresh.refreshToken()).andExpect(status().isOk());
    }

    @Test
    void deletedIdentityRemainsReservedForRegistrationGoogleAndPasswordRecovery() throws Exception {
        var operator = superAdmin();
        var target = activeMember(operator);
        var session = signIn(target);
        String existingSubject = UUID.randomUUID().toString();
        googleCallback("existing-provider-code", existingSubject, target.email()).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("AUTHENTICATED"));
        assertThat(googleLink(existingSubject)).containsExactly(target.id());
        int federatedHistory = jdbc.queryForObject("""
                SELECT count(*) FROM federated_identities_aud a JOIN federated_identities f ON f.id = a.id
                WHERE f.user_id = ?
                """, Integer.class, target.id());
        assertThat(federatedHistory).isPositive();

        var ack = read(recoveryRequest(target.email()), 200);
        var otp = ArgumentCaptor.forClass(String.class);
        verify(mail).sendPasswordResetOtp(eq(target.email()), otp.capture(), any(Duration.class));
        clearInvocations(mail);
        int accountsBefore = jdbc.queryForObject("SELECT count(*) FROM users", Integer.class);
        int auditBefore = accountAuditCount(target);
        var reviewed = review(operator, target.email());
        change(operator, reviewed, "deletion").andExpect(status().isNoContent());
        assertThat(accountStatus(target)).isEqualTo("DELETED");
        assertThat(accountAuditCount(target)).isEqualTo(auditBefore + 1);
        assertThat(directory(operator, target.email())).isEmpty();
        admitted(session.authorization()).andExpect(status().isUnauthorized());
        noSession(refresh(session.refreshToken()).andExpect(status().isUnauthorized()));
        noSession(login(target).andExpect(status().isForbidden()));

        String canonicalVariant = target.email().toUpperCase(Locale.ROOT);
        noSession(mvc.perform(post(AUTH + "/register").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("email", canonicalVariant, "password", PASSWORD,
                        "firstName", "Duplicate", "lastName", "Applicant")))).andExpect(status().isConflict()));
        noSession(googleCallback("linked-provider-code", existingSubject, target.email()).andExpect(status().isForbidden()));
        String unlinkedSubject = UUID.randomUUID().toString();
        noSession(googleCallback("unlinked-provider-code", unlinkedSubject, target.email()).andExpect(status().isForbidden()));
        assertThat(googleLink(existingSubject)).containsExactly(target.id());
        assertThat(googleLink(unlinkedSubject)).isEmpty();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM users", Integer.class)).isEqualTo(accountsBefore);

        assertThat(read(recoveryRequest(canonicalVariant), 200)).isEqualTo(ack);
        verifyNoInteractions(mail);
        String passwordFingerprint = passwordFingerprint(target);
        mvc.perform(post(AUTH + "/password-reset/confirm").contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("email", canonicalVariant, "otp", otp.getValue(),
                                "newPassword", "NewFixturePassword123!"))))
                .andExpect(status().isBadRequest());
        assertThat(passwordFingerprint(target).equals(passwordFingerprint)).as("password hash unchanged").isTrue();
        assertThat(accountStatus(target)).isEqualTo("DELETED");
        assertThat(accountAuditCount(target)).isEqualTo(auditBefore + 1);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM federated_identities_aud a JOIN federated_identities f ON f.id = a.id
                WHERE f.user_id = ?
                """, Integer.class, target.id())).isEqualTo(federatedHistory);
    }

    private Account activeMember(Session operator) throws Exception {
        var account = registerApplicant();
        approve(operator, account);
        return account;
    }

    private int activeSuperAdmins() {
        return jdbc.queryForObject("""
                SELECT count(*) FROM users u JOIN user_roles r ON r.user_id = u.id
                WHERE u.status = 'ACTIVE' AND r.role_name = 'SUPER_ADMIN'
                """, Integer.class);
    }

    private String accountStatus(Account account) {
        return jdbc.queryForObject("SELECT status FROM users WHERE id = ?", String.class, account.id());
    }

    private int accountAuditCount(Account account) {
        return jdbc.queryForObject("SELECT count(*) FROM users_aud WHERE id = ?", Integer.class, account.id());
    }

    private String passwordFingerprint(Account account) {
        return jdbc.queryForObject("SELECT md5(password_hash) FROM users WHERE id = ?", String.class, account.id());
    }

    private List<UUID> googleLink(String subject) {
        return jdbc.queryForList("SELECT user_id FROM federated_identities WHERE provider = 'GOOGLE' AND provider_subject_id = ?",
                UUID.class, subject);
    }

    private ResultActions googleCallback(String code, String subject, String email) throws Exception {
        google.respondWith(code, subject, email);
        var start = mvc.perform(get(GOOGLE).secure(true)).andExpect(status().isFound()).andReturn().getResponse();
        String state = UriComponentsBuilder.fromUriString(start.getHeader(LOCATION)).build().getQueryParams().getFirst("state");
        String[] binding = start.getHeader(SET_COOKIE).split(";", 2)[0].split("=", 2);
        return mvc.perform(post(GOOGLE + "/callback").secure(true).cookie(new Cookie(binding[0], binding[1]))
                .contentType(APPLICATION_JSON).content(json.writeValueAsBytes(Map.of("code", code, "state", state))));
    }

    private ResultActions recoveryRequest(String email) throws Exception {
        return mvc.perform(post(AUTH + "/password-reset/request").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("email", email))));
    }

    private ResultActions admitted(String authorization) throws Exception {
        return mvc.perform(get(RBAC + "/me/access").header(AUTHORIZATION, authorization));
    }

    private ResultActions refresh(String token) throws Exception {
        return mvc.perform(post(AUTH + "/refresh").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("refreshToken", token))));
    }

    private void assertOldCredentialsDenied(Session first, Session second, String rotatedBearer, String replacement)
            throws Exception {
        for (String bearer : List.of(first.authorization(), rotatedBearer, second.authorization())) {
            admitted(bearer).andExpect(status().isUnauthorized());
        }
        for (String token : List.of(first.refreshToken(), replacement, second.refreshToken())) {
            noSession(refresh(token).andExpect(status().isUnauthorized()));
        }
    }

    private static void noSession(ResultActions result) throws Exception {
        result.andExpect(jsonPath("$.accessToken").doesNotExist()).andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(jsonPath("$.mfaToken").doesNotExist());
    }

    private static void stale(ResultActions result) throws Exception {
        result.andExpect(status().isConflict()).andExpect(content().contentTypeCompatibleWith(APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("STALE_REVISION"));
    }

    private JsonNode directory(Session actor, String email) throws Exception {
        var page = read(mvc.perform(post(ACCOUNTS + "/search").header(AUTHORIZATION, actor.authorization())
                .contentType(APPLICATION_JSON).content(json.writeValueAsBytes(Map.of("mode", "REGISTERED_EMAIL", "term", email)))), 200);
        assertThat(page.path("items").isArray()).isTrue();
        return page.path("items");
    }

    private Review review(Session actor, String email) throws Exception {
        var items = directory(actor, email);
        assertThat(items).hasSize(1);
        String ref = requiredText(items.get(0), "accountRef");
        return detail(read(mvc.perform(get(ACCOUNTS + "/{ref}", ref).header(AUTHORIZATION, actor.authorization())), 200));
    }

    private ResultActions change(Session actor, Review review, String action) throws Exception {
        var body = json.createObjectNode().put("expectedRevision", review.revision());
        if (action.equals("deletion")) body.put("confirmed", true);
        return mvc.perform(post(ACCOUNTS + "/{ref}/" + action, review.ref()).header(AUTHORIZATION, actor.authorization())
                .contentType(APPLICATION_JSON).content(body.toString()));
    }

    private JsonNode read(ResultActions result, int expectedStatus) throws Exception {
        return json.readTree(result.andExpect(status().is(expectedStatus))
                .andReturn().getResponse().getContentAsByteArray());
    }

    private static Review detail(JsonNode node) {
        return new Review(requiredText(node, "accountRef"), requiredText(node, "revision"),
                requiredText(node, "role"), requiredText(node, "status"));
    }

    private static String requiredText(JsonNode node, String field) {
        assertThat(node.path(field).isTextual()).as(field).isTrue();
        assertThat(node.path(field).asText()).as(field).isNotBlank();
        return node.path(field).asText();
    }

    private record Review(String ref, String revision, String role, String status) {}
}
