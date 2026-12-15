package com.finflow.modules.rbac.persistence;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Component
public class RbacAccessRepository {

    private static final Set<String> REQUIRED_DEFAULTS = Set.of("RBAC:FEATURE_READ", "RBAC:REQUEST_CREATE");
    private static final String PRIVILEGE_COLUMNS = "code, label, default_eligible, requestable";
    private static final String GRANT_COLUMNS =
            "account_id, privilege_code, origin, baseline_revision, request_id, granted_at";
    private static final RowMapper<Privilege> PRIVILEGE_MAPPER = (rs, row) -> new Privilege(
            rs.getString("code"), rs.getString("label"), rs.getBoolean("default_eligible"),
            rs.getBoolean("requestable"));
    private static final RowMapper<MemberGrant> GRANT_MAPPER = (rs, row) -> new MemberGrant(
            rs.getObject("account_id", UUID.class), rs.getString("privilege_code"),
            GrantOrigin.valueOf(rs.getString("origin")), rs.getObject("baseline_revision", Long.class),
            rs.getObject("request_id", UUID.class), rs.getObject("granted_at", OffsetDateTime.class).toInstant());

    private final NamedParameterJdbcTemplate jdbc;

    public RbacAccessRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public record Privilege(String code, String label, boolean defaultEligible, boolean requestable) {}

    public record Baseline(long revision, Set<String> privileges) {
        public Baseline {
            privileges = Set.copyOf(privileges);
        }
    }

    public record BaselineChange(Baseline before, Baseline after) {
        public boolean changed() {
            return before.revision() != after.revision();
        }
    }

    public enum GrantOrigin { BASELINE, REQUEST }

    public record MemberGrant(UUID accountId, String privilegeCode, GrantOrigin origin, Long baselineRevision,
                              UUID requestId, Instant grantedAt) {}

    public static Set<String> requiredDefaultPrivileges() {
        return REQUIRED_DEFAULTS;
    }

    public Optional<Privilege> findPrivilege(String code) {
        return jdbc.query("SELECT " + PRIVILEGE_COLUMNS + " FROM rbac_privileges WHERE code = :code",
                Map.of("code", code), PRIVILEGE_MAPPER).stream().findFirst();
    }

    public List<Privilege> listPrivileges() {
        return jdbc.query("SELECT " + PRIVILEGE_COLUMNS + " FROM rbac_privileges ORDER BY code",
                PRIVILEGE_MAPPER);
    }

    public List<Privilege> listDefaultEligiblePrivileges() {
        return jdbc.query("SELECT " + PRIVILEGE_COLUMNS + " FROM rbac_privileges WHERE default_eligible ORDER BY code",
                PRIVILEGE_MAPPER);
    }

    public Set<String> rolePrivileges(String role) {
        return Set.copyOf(jdbc.queryForList("""
                SELECT privilege_code FROM rbac_role_privileges WHERE role_name = :role
                """, Map.of("role", role), String.class));
    }

    public Set<String> effectivePrivileges(UUID accountId, String role) {
        if (role == null) {
            return Set.of();
        }
        if (!"END_USER".equals(role)) {
            return rolePrivileges(role);
        }
        return Set.copyOf(jdbc.queryForList("""
                SELECT privilege_code FROM rbac_role_privileges WHERE role_name = 'END_USER'
                UNION
                SELECT privilege_code FROM rbac_member_grants WHERE account_id = :accountId
                """, Map.of("accountId", accountId), String.class));
    }

    public Baseline readBaseline() {
        return Objects.requireNonNull(jdbc.query("""
                SELECT p.revision, d.privilege_code
                  FROM rbac_default_policy p LEFT JOIN rbac_default_privileges d ON true
                 WHERE p.id = 1
                """, rs -> {
            if (!rs.next()) {
                throw new IllegalStateException("Missing RBAC baseline header");
            }
            long revision = rs.getLong("revision");
            Set<String> privileges = new LinkedHashSet<>();
            do {
                String code = rs.getString("privilege_code");
                if (code != null) {
                    privileges.add(code);
                }
            } while (rs.next());
            return new Baseline(revision, privileges);
        }));
    }

    /** Acquire before account locks in commands that consume or replace the baseline. */
    @Transactional(propagation = Propagation.MANDATORY)
    public Baseline lockBaseline() {
        // Read membership separately so it reflects a concurrent writer's commit after waiting.
        jdbc.queryForObject("SELECT revision FROM rbac_default_policy WHERE id = 1 FOR UPDATE",
                Map.of(), Long.class);
        return readBaseline();
    }

    /** Empty means a stale revision; an identical replacement returns an unchanged pair. */
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<BaselineChange> replaceBaseline(long expectedRevision, Collection<String> privileges) {
        Baseline before = lockBaseline();
        if (expectedRevision != before.revision()) {
            return Optional.empty();
        }
        Set<String> requested = new LinkedHashSet<>();
        for (String code : privileges) {
            if (code == null || !requested.add(code)) {
                throw new IllegalArgumentException("Baseline privileges must be non-null and unique");
            }
        }
        if (!requested.containsAll(REQUIRED_DEFAULTS)) {
            throw new IllegalArgumentException("Baseline is missing required privileges");
        }
        if (jdbc.queryForList("""
                SELECT code FROM rbac_privileges WHERE default_eligible AND code IN (:codes)
                """, Map.of("codes", requested), String.class).size() != requested.size()) {
            throw new IllegalArgumentException("Baseline contains unknown or ineligible privileges");
        }
        if (before.privileges().equals(requested)) {
            return Optional.of(new BaselineChange(before, before));
        }

        Set<String> removed = new LinkedHashSet<>(before.privileges());
        removed.removeAll(requested);
        if (!removed.isEmpty()) {
            jdbc.update("DELETE FROM rbac_default_privileges WHERE privilege_code IN (:codes)",
                    Map.of("codes", removed));
        }
        Set<String> added = new LinkedHashSet<>(requested);
        added.removeAll(before.privileges());
        if (!added.isEmpty()) {
            jdbc.update("""
                    INSERT INTO rbac_default_privileges (privilege_code)
                    SELECT code FROM rbac_privileges WHERE code IN (:codes)
                    """, Map.of("codes", added));
        }
        Long revision = jdbc.queryForObject("""
                UPDATE rbac_default_policy SET revision = revision + 1 WHERE id = 1 RETURNING revision
                """, Map.of(), Long.class);
        return Optional.of(new BaselineChange(before, new Baseline(revision, requested)));
    }


    public List<MemberGrant> listMemberGrants(UUID accountId) {
        return jdbc.query("SELECT " + GRANT_COLUMNS + """
                 FROM rbac_member_grants WHERE account_id = :id ORDER BY privilege_code
                """, Map.of("id", accountId), GRANT_MAPPER);
    }

    /** Returns only newly inserted grants; the caller holds the baseline and target account locks. */
    @Transactional(propagation = Propagation.MANDATORY)
    public List<MemberGrant> grantBaseline(UUID accountId, Baseline baseline) {
        if (baseline.privileges().isEmpty()) {
            return List.of();
        }
        return jdbc.query("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, baseline_revision)
                SELECT :id, code, 'BASELINE', :revision FROM unnest(ARRAY[:codes]::varchar[]) AS codes(code)
                ON CONFLICT (account_id, privilege_code) DO NOTHING
                RETURNING
                """ + GRANT_COLUMNS, Map.of("id", accountId, "revision", baseline.revision(),
                "codes", baseline.privileges()), GRANT_MAPPER);
    }

    /** Caller holds the account/request locks and has verified the approved request matches this grant. */
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<MemberGrant> grantRequest(UUID accountId, String privilegeCode, UUID approvedRequestId) {
        return jdbc.query("""
                INSERT INTO rbac_member_grants (account_id, privilege_code, origin, request_id)
                VALUES (:id, :code, 'REQUEST', :requestId)
                ON CONFLICT (account_id, privilege_code) DO NOTHING
                RETURNING
                """ + GRANT_COLUMNS, Map.of("id", accountId, "code", privilegeCode, "requestId", approvedRequestId),
                GRANT_MAPPER).stream().findFirst();
    }

    /** Returns the deleted rows for auditing; the caller holds the target account lock. */
    @Transactional(propagation = Propagation.MANDATORY)
    public List<MemberGrant> deleteMemberGrants(UUID accountId) {
        return jdbc.query("DELETE FROM rbac_member_grants WHERE account_id = :id RETURNING " + GRANT_COLUMNS,
                Map.of("id", accountId), GRANT_MAPPER);
    }
}
