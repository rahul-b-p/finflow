package com.finflow.modules.foundation.service;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Service
public class RbacIdentityService implements RbacIdentityPort {

    private static final Set<String> BUILT_IN_ROLES = Set.of("END_USER", "ADMIN", "SUPER_ADMIN");
    private static final int RBAC_LOCK_NAMESPACE = 0x52424143;
    private static final int SUPER_ADMIN_MUTATION_LOCK = 1;
    private static final String ACCOUNT_SELECT = """
            SELECT u.id, u.status, r.role_name, r.assigned_at
              FROM users u LEFT JOIN user_roles r ON r.user_id = u.id
            """;
    private static final RowMapper<Account> ACCOUNT_MAPPER = (rs, row) -> {
        OffsetDateTime assignedAt = rs.getObject("assigned_at", OffsetDateTime.class);
        return new Account(rs.getObject("id", UUID.class), rs.getString("status"), rs.getString("role_name"),
                assignedAt == null ? null : assignedAt.toInstant());
    };

    private final NamedParameterJdbcTemplate jdbc;

    public RbacIdentityService(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<Account> find(UUID accountId) {
        return jdbc.query(ACCOUNT_SELECT + "WHERE u.id = :id", Map.of("id", accountId), ACCOUNT_MAPPER)
                .stream().findFirst();
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public Map<UUID, Account> lockAccounts(Collection<UUID> accountIds) {
        if (accountIds.isEmpty()) {
            return Map.of();
        }
        List<UUID> locked = jdbc.queryForList("""
                SELECT id FROM users WHERE id IN (:ids) ORDER BY id FOR UPDATE
                """, Map.of("ids", Set.copyOf(accountIds)), UUID.class);
        if (locked.isEmpty()) {
            return Map.of();
        }
        // Project after acquiring the locks so READ COMMITTED sees role changes made by the previous lock holder.
        Map<UUID, Account> accounts = new LinkedHashMap<>();
        jdbc.query(ACCOUNT_SELECT + "WHERE u.id IN (:ids) ORDER BY u.id", Map.of("ids", locked), ACCOUNT_MAPPER)
                .forEach(account -> accounts.put(account.id(), account));
        return Collections.unmodifiableMap(accounts);
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<Account> activate(UUID accountId) {
        // Use SQL so the caller's explicit RBAC audit is the only revision for this transition.
        int updated = jdbc.update("""
                UPDATE users u SET status = 'ACTIVE', updated_at = statement_timestamp()
                 WHERE u.id = :id AND u.status = 'PENDING_APPROVAL'
                   AND EXISTS (SELECT 1 FROM user_roles r WHERE r.user_id = u.id AND r.role_name = 'END_USER')
                """, Map.of("id", accountId));
        return updated == 0 ? Optional.empty() : find(accountId);
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<Account> assign(UUID accountId, String expectedRole, String role) {
        if (role == null || !BUILT_IN_ROLES.contains(role)
                || expectedRole == null || !BUILT_IN_ROLES.contains(expectedRole)) {
            throw new IllegalArgumentException("Role assignments require built-in roles");
        }
        if (role.equals(expectedRole)) {
            return Optional.empty();
        }
        int updated = jdbc.update("""
                UPDATE user_roles r SET role_name = :role, assigned_at = statement_timestamp()
                  FROM users u
                 WHERE r.user_id = :id AND u.id = r.user_id AND u.status = 'ACTIVE'
                   AND r.role_name = :expectedRole
                """, Map.of("id", accountId, "role", role, "expectedRole", expectedRole));
        return updated == 0 ? Optional.empty() : find(accountId);
    }

    @Override
    public TargetPage listRoleTargets(UUID actorId, boolean includeSuperAdmins, int page, int size) {
        if (page < 0 || size < 1 || size > 100) {
            throw new IllegalArgumentException("Invalid role target page or size");
        }
        List<Account> accounts = jdbc.query(ACCOUNT_SELECT + """
                WHERE u.status = 'ACTIVE' AND u.id <> :actorId
                  AND r.role_name IS NOT NULL AND (:includeSuperAdmins OR r.role_name <> 'SUPER_ADMIN')
                ORDER BY u.id LIMIT :limit OFFSET :offset
                """, Map.of("actorId", actorId, "includeSuperAdmins", includeSuperAdmins,
                "limit", size + 1, "offset", (long) page * size), ACCOUNT_MAPPER);
        return new TargetPage(accounts.subList(0, Math.min(size, accounts.size())), accounts.size() > size);
    }

    @Override
    public long countActiveByRole(String role) {
        return jdbc.queryForObject("""
                SELECT count(*) FROM user_roles r JOIN users u ON u.id = r.user_id
                 WHERE r.role_name = :role AND u.status = 'ACTIVE'
                """, Map.of("role", role), Long.class);
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public void lockSuperAdminMutationGuard() {
        jdbc.query("SELECT pg_advisory_xact_lock(:namespace, :key)",
                Map.of("namespace", RBAC_LOCK_NAMESPACE, "key", SUPER_ADMIN_MUTATION_LOCK), rs -> null);
    }
}
