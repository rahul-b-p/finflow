package com.finflow.modules.rbac;

import com.finflow.modules.foundation.entity.User;
import com.finflow.modules.foundation.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@DirtiesContext
class RbacTestSupportIT extends RbacTestSupport {

    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private UserRepository users;
    @Autowired private PasswordEncoder passwords;

    @Test
    void fixtureTracksLiveMemberAccessWithoutReissuingTheBearer() throws Exception {
        assertThat(jdbc.queryForObject("SHOW server_version_num", Integer.class)).isBetween(150000, 159999);
        registerRequestableCapability();
        String code = REQUESTABLE_CAPABILITY.code();
        assertThat(jdbc.queryForObject("""
                SELECT requestable AND NOT default_eligible FROM rbac_privileges WHERE code = ?
                """, Boolean.class, code)).isTrue();
        assertThat(jdbc.queryForObject("""
                SELECT tgenabled::text FROM pg_trigger
                WHERE tgrelid = 'rbac_privileges'::regclass AND tgname = 'rbac_catalog_migration_only'
                """, String.class)).isEqualTo("A");

        var member = new User();
        member.setEmail("fixture-member@rbac.example.test");
        member.setPasswordHash(passwords.encode(UUID.randomUUID().toString()));
        member.setFirstName("Fixture");
        member.setLastName("Member");
        member.setStatus("ACTIVE");
        UUID memberId = users.saveAndFlush(member).getId();
        jdbc.update("INSERT INTO user_roles (user_id, role_name) VALUES (?, 'END_USER')", memberId);
        var bearer = bearer(memberId, member.getEmail(), List.of("SUPER_ADMIN"));

        mvc.perform(post(FIXTURE_ACTION)).andExpect(status().isUnauthorized());
        performFixture(bearer).andExpect(status().isForbidden());

        jdbc.update("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, request_id)
                VALUES (?, ?, 'REQUEST', ?)
                """, memberId, code, UUID.randomUUID());
        performFixture(bearer).andExpect(status().isNoContent());

        jdbc.update("UPDATE user_roles SET role_name = 'ADMIN' WHERE user_id = ?", memberId);
        performFixture(bearer).andExpect(status().isForbidden());
        jdbc.update("INSERT INTO rbac_role_privileges (role_name, privilege_code) VALUES ('ADMIN', ?)", code);
        performFixture(bearer).andExpect(status().isNoContent());
        jdbc.update("DELETE FROM rbac_role_privileges WHERE role_name = 'ADMIN' AND privilege_code = ?", code);
        performFixture(bearer).andExpect(status().isForbidden());

        sessions.revokeSession(bearer.sessionId());
        performFixture(bearer).andExpect(status().isUnauthorized());
    }

    private ResultActions performFixture(Bearer bearer) throws Exception {
        return mvc.perform(post(FIXTURE_ACTION).header(AUTHORIZATION, bearer.authorization()));
    }
}
