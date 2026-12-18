package com.finflow.modules.rbac;

import com.finflow.core.crypto.CryptoUtils;
import com.finflow.modules.foundation.service.EmailLookupKey;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@DirtiesContext
class MyAccessContractTest extends RbacTestSupport {
    private static final String ROOT = "/api/v1/rbac";
    private static final String PATH = ROOT + "/me/access";
    private static final String EMAIL = "access@rbac.example.test";

    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;

    @Test
    void returnsOnlyCurrentCodesAndRechecksTheSameSessionAfterAChange() throws Exception {
        String email = "current-" + EMAIL;
        UUID id = account(jdbc, email, "ACTIVE", "END_USER");
        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, baseline_revision)
                VALUES (?, 'RBAC:FEATURE_READ', 'BASELINE', 1)
                """, id);
        var session = bearer(id, email, List.of("SUPER_ADMIN"));

        mvc.perform(get(PATH).header(AUTHORIZATION, session.authorization()))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(header().string(CACHE_CONTROL, "no-store, private"))
                .andExpect(content().json("""
                        {"privileges":["AUTH:LOGOUT","AUTH:MFA_CONFIRM","AUTH:MFA_DISABLE","AUTH:MFA_SETUP",
                                       "RBAC:FEATURE_READ","RBAC:SELF_READ"]}
                        """, true))
                .andExpect(content().string(not(containsString(id.toString()))))
                .andExpect(content().string(not(containsString(session.sessionId()))));

        jdbc.update("DELETE FROM rbac_member_grants WHERE account_id = ?", id);
        mvc.perform(get(PATH).header(AUTHORIZATION, session.authorization()))
                .andExpect(status().isOk())
                .andExpect(content().json("""
                        {"privileges":["AUTH:LOGOUT","AUTH:MFA_CONFIRM","AUTH:MFA_DISABLE","AUTH:MFA_SETUP","RBAC:SELF_READ"]}
                        """, true));
        mvc.perform(get(ROOT + "/me/features").header(AUTHORIZATION, session.authorization()))
                .andExpect(status().isForbidden());
    }

    @Test
    void unauthenticatedInactiveAndRevokedSessionsAreUnauthorized() throws Exception {
        mvc.perform(get(PATH)).andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
        String email = "inactive-" + EMAIL;
        UUID id = account(jdbc, email, "PENDING_APPROVAL", "END_USER");
        var session = bearer(id, email, List.of("END_USER"));
        mvc.perform(get(PATH).header(AUTHORIZATION, session.authorization()))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.errorCode").value("INVALID_CREDENTIALS"));

        jdbc.update("UPDATE users SET status = 'ACTIVE' WHERE id = ?", id);
        sessions.revokeSession(session.sessionId());
        mvc.perform(get(PATH).header(AUTHORIZATION, session.authorization()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void liveRoleAndPolicyAreAuthoritativeNotAdminLabelsOrSessionRoles() throws Exception {
        String email = "live-" + EMAIL;
        UUID id = account(jdbc, email, "ACTIVE", "END_USER");
        var session = bearer(id, email, List.of("END_USER", "ADMIN", "SUPER_ADMIN"));
        mvc.perform(get(PATH).header(AUTHORIZATION, session.authorization()))
                .andExpect(status().isOk())
                .andExpect(content().json("""
                        {"privileges":["AUTH:LOGOUT","AUTH:MFA_CONFIRM","AUTH:MFA_DISABLE","AUTH:MFA_SETUP","RBAC:SELF_READ"]}
                        """, true));

        jdbc.update("UPDATE user_roles SET role_name = 'ADMIN' WHERE user_id = ?", id);
        mvc.perform(get(PATH).header(AUTHORIZATION, session.authorization()))
                .andExpect(status().isOk())
                .andExpect(content().json("""
                        {"privileges":["ADMIN:ACCOUNT_DELETE","ADMIN:ACCOUNT_READ","ADMIN:ACCOUNT_REINSTATE",
                                       "ADMIN:ACCOUNT_SUSPEND","ADMIN:AUDIT_READ","ADMIN:REGISTRATION_DECIDE",
                                       "ADMIN:REGISTRATION_READ","AUTH:LOGOUT","AUTH:MFA_CONFIRM","AUTH:MFA_DISABLE",
                                       "AUTH:MFA_SETUP","RBAC:ACCOUNT_APPROVAL_APPLY","RBAC:REQUEST_REVIEW",
                                       "RBAC:ROLE_READ","RBAC:SELF_READ"]}
                        """, true));

        jdbc.update("DELETE FROM rbac_role_privileges WHERE role_name = 'ADMIN' AND privilege_code = 'RBAC:SELF_READ'");
        try {
            mvc.perform(get(PATH).header(AUTHORIZATION, session.authorization()))
                    .andExpect(status().isForbidden())
                    .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"))
                    .andExpect(jsonPath("$.privileges").doesNotExist());
        } finally {
            jdbc.update("INSERT INTO rbac_role_privileges (role_name, privilege_code) VALUES ('ADMIN', 'RBAC:SELF_READ') ON CONFLICT DO NOTHING");
        }
    }

    @Test
    void entitlementStorageFailureIsUnavailableNotAnEmptySuccess() throws Exception {
        String email = "unavailable-" + EMAIL;
        UUID id = account(jdbc, email, "ACTIVE", "END_USER");
        var session = bearer(id, email, List.of("END_USER"));
        jdbc.execute("ALTER TABLE rbac_member_grants RENAME TO temporarily_unavailable_grants");
        try {
            mvc.perform(get(PATH).header(AUTHORIZATION, session.authorization()))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                    .andExpect(header().string(CACHE_CONTROL, containsString("no-store")))
                    .andExpect(jsonPath("$.errorCode").value("RBAC_UNAVAILABLE"))
                    .andExpect(jsonPath("$.privileges").doesNotExist());
        } finally {
            jdbc.execute("ALTER TABLE temporarily_unavailable_grants RENAME TO rbac_member_grants");
        }
    }

    static UUID account(JdbcTemplate jdbc, String email, String status, String role) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO users (id, email, email_lookup_hash, password_hash, first_name, last_name, status)
                VALUES (?, ?, ?, 'unused-test-hash', ?, ?, ?)
                """, id, CryptoUtils.encrypt(email), EmailLookupKey.hash(email),
                CryptoUtils.encrypt("Test"), CryptoUtils.encrypt("Member"), status);
        jdbc.update("INSERT INTO user_roles (user_id, role_name) VALUES (?, ?)", id, role);
        return id;
    }
}
