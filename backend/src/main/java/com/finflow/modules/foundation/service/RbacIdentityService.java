package com.finflow.modules.foundation.service;

import com.finflow.core.crypto.CryptoUtils;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Service
public class RbacIdentityService implements RbacIdentityPort, AccountLifecyclePort {

    private static final Set<String> BUILT_IN_ROLES = Set.of("END_USER", "ADMIN", "SUPER_ADMIN");
    private static final int RBAC_LOCK_NAMESPACE = 0x52424143;
    private static final int SUPER_ADMIN_MUTATION_LOCK = 1;
    private static final int NAME_SCAN_BATCH_SIZE = 250;
    private static final String ACCOUNT_SELECT = """
            SELECT u.id, u.status, r.role_name, r.assigned_at
              FROM users u LEFT JOIN user_roles r ON r.user_id = u.id
            """;
    private static final String MANAGED_ACCOUNT_SELECT = """
            SELECT u.id, u.first_name, u.last_name, u.status, r.role_name, u.management_revision, u.auth_generation
              FROM users u LEFT JOIN user_roles r ON r.user_id = u.id
             WHERE u.id = :id
            """;
    private static final String DIRECTORY_SUMMARY_COLUMNS = """
            SELECT u.id, u.first_name, u.last_name, u.status, u.created_at
              FROM users u
             WHERE u.status <> 'DELETED'
            """;
    private static final RowMapper<Account> ACCOUNT_MAPPER = (rs, row) -> {
        OffsetDateTime assignedAt = rs.getObject("assigned_at", OffsetDateTime.class);
        return new Account(rs.getObject("id", UUID.class), rs.getString("status"), rs.getString("role_name"),
                assignedAt == null ? null : assignedAt.toInstant());
    };
    private static final RowMapper<ManagedAccount> MANAGED_ACCOUNT_MAPPER = (rs, row) -> {
        String status = rs.getString("status");
        boolean deleted = "DELETED".equals(status);
        String displayName = deleted ? "" : (CryptoUtils.decrypt(rs.getString("first_name"))
                + " " + CryptoUtils.decrypt(rs.getString("last_name"))).strip();
        return new ManagedAccount(rs.getObject("id", UUID.class), displayName, status, rs.getString("role_name"),
                rs.getLong("management_revision"), rs.getLong("auth_generation"));
    };
    private static final RowMapper<ManagedAccountSummary> SUMMARY_MAPPER = (rs, row) -> new ManagedAccountSummary(
            rs.getObject("id", UUID.class),
            (CryptoUtils.decrypt(rs.getString("first_name")) + " " + CryptoUtils.decrypt(rs.getString("last_name"))).strip(),
            rs.getString("status"),
            rs.getObject("created_at", OffsetDateTime.class));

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
        return transitionPending(accountId, "ACTIVE");
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<Account> reject(UUID accountId) {
        return transitionPending(accountId, "REJECTED");
    }

    private Optional<Account> transitionPending(UUID accountId, String status) {
        // Use SQL so the caller's explicit RBAC audit is the only revision for this transition.
        int updated = jdbc.update("""
                UPDATE users u SET status = :status, management_revision = management_revision + 1,
                       updated_at = statement_timestamp()
                 WHERE u.id = :id AND u.status = 'PENDING_APPROVAL'
                   AND EXISTS (SELECT 1 FROM user_roles r WHERE r.user_id = u.id AND r.role_name = 'END_USER')
                """, Map.of("id", accountId, "status", status));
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
        if (updated == 0) {
            return Optional.empty();
        }
        jdbc.update("""
                UPDATE users SET management_revision = management_revision + 1, updated_at = statement_timestamp()
                 WHERE id = :id
                """, Map.of("id", accountId));
        return find(accountId);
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

    @Override
    public DirectoryPage searchDirectory(SearchMode mode, String term, DirectoryPosition after, int size) {
        if (size < 1 || size > 100 || ((mode == null) != (term == null))) {
            throw new IllegalArgumentException("Invalid directory search request");
        }
        if (mode == SearchMode.REGISTERED_EMAIL) {
            String canonical = EmailLookupKey.normalize(term);
            if (canonical.isEmpty()) {
                throw new IllegalArgumentException("Email search term must not be blank");
            }
            String hash = EmailLookupKey.hash(canonical);
            String sql = """
                    SELECT u.id, u.email, u.first_name, u.last_name, u.status, u.created_at
                      FROM users u
                     WHERE u.email_lookup_hash = :hash AND u.status <> 'DELETED'
                    """ + (after == null ? "" : " AND (u.created_at, u.id) > (:createdAt, :id)");
            Map<String, Object> params = after == null
                    ? Map.of("hash", hash)
                    : Map.of("hash", hash, "createdAt", after.createdAt(), "id", after.id());
            List<ManagedAccountSummary> matches = jdbc.query(sql, params, (rs, row) -> {
                String decryptedEmail = CryptoUtils.decrypt(rs.getString("email"));
                if (!canonical.equalsIgnoreCase(decryptedEmail)) {
                    return null;
                }
                return SUMMARY_MAPPER.mapRow(rs, row);
            }).stream().filter(Objects::nonNull).toList();
            return new DirectoryPage(matches, Optional.empty());
        }
        if (mode == SearchMode.DISPLAY_NAME) {
            String needle = term.trim().toLowerCase(Locale.ROOT);
            if (needle.isEmpty()) {
                throw new IllegalArgumentException("Display name search term must not be blank");
            }
            List<ManagedAccountSummary> matches = new ArrayList<>(size + 1);
            DirectoryPosition cursor = after;
            while (matches.size() <= size) {
                List<ManagedAccountSummary> batch = queryDirectoryBatch(cursor, NAME_SCAN_BATCH_SIZE);
                if (batch.isEmpty()) {
                    break;
                }
                for (ManagedAccountSummary row : batch) {
                    if (row.displayName().toLowerCase(Locale.ROOT).contains(needle)) {
                        matches.add(row);
                        if (matches.size() > size) {
                            break;
                        }
                    }
                }
                if (batch.size() < NAME_SCAN_BATCH_SIZE) {
                    break;
                }
                ManagedAccountSummary lastScanned = batch.get(batch.size() - 1);
                cursor = new DirectoryPosition(lastScanned.createdAt(), lastScanned.id());
            }
            return pageFromMatches(matches, size);
        }
        return pageFromMatches(queryDirectoryBatch(after, size + 1), size);
    }

    @Override
    public Optional<ManagedAccount> findManagedAccount(UUID accountId) {
        if (accountId == null) {
            return Optional.empty();
        }
        return jdbc.query(MANAGED_ACCOUNT_SELECT, Map.of("id", accountId), MANAGED_ACCOUNT_MAPPER)
                .stream().findFirst();
    }

    @Override
    public long countActiveSuperAdmins() {
        return countActiveByRole("SUPER_ADMIN");
    }

    @Override
    @Transactional
    public TransitionResult applyLifecycleTransition(UUID actorId, UUID targetId, LifecycleAction action,
                                                     long expectedRevision, LifecycleCallback callback) {
        if (actorId == null || targetId == null || action == null || expectedRevision < 1 || callback == null) {
            throw new IllegalArgumentException("Invalid lifecycle transition request");
        }
        if (actorId.equals(targetId)) {
            return new TransitionResult(TransitionOutcome.ACCESS_DENIED, null, null);
        }
        // Keep the same advisory-lock then UUID-ordered row-lock order as RoleAssignmentService.
        lockSuperAdminMutationGuard();
        lockAccounts(List.of(actorId, targetId));
        callback.authorizeUnderLock();

        ManagedAccount actor = findManagedAccount(actorId).orElse(null);
        if (actor == null || !"ACTIVE".equals(actor.status())) {
            return new TransitionResult(TransitionOutcome.INVALID_CREDENTIALS, null, null);
        }
        ManagedAccount target = findManagedAccount(targetId).orElse(null);
        if (target == null || "DELETED".equals(target.status())) {
            return new TransitionResult(TransitionOutcome.NOT_FOUND, null, null);
        }
        boolean adminTarget = "ADMIN".equals(target.role()) || "SUPER_ADMIN".equals(target.role());
        if (adminTarget && !"SUPER_ADMIN".equals(actor.role())) {
            return new TransitionResult(TransitionOutcome.ACCESS_DENIED, target, target);
        }
        if (target.managementRevision() != expectedRevision) {
            return new TransitionResult(TransitionOutcome.STALE_REVISION, target, target);
        }

        switch (action) {
            case SUSPEND -> {
                if ("SUSPENDED".equals(target.status())) {
                    return new TransitionResult(TransitionOutcome.NO_OP, target, target);
                }
                if (!"ACTIVE".equals(target.status())) {
                    return new TransitionResult(TransitionOutcome.CONFLICT, target, target);
                }
                if ("SUPER_ADMIN".equals(target.role()) && countActiveByRole("SUPER_ADMIN") <= 1) {
                    return new TransitionResult(TransitionOutcome.CONFLICT, target, target);
                }
                int updatedRows = jdbc.update("""
                        UPDATE users
                           SET status = 'SUSPENDED',
                               management_revision = management_revision + 1,
                               auth_generation = auth_generation + 1,
                               updated_at = statement_timestamp()
                         WHERE id = :id AND status = 'ACTIVE' AND management_revision = :rev
                        """, Map.of("id", targetId, "rev", expectedRevision));
                if (updatedRows != 1) {
                    return new TransitionResult(TransitionOutcome.STALE_REVISION, target, target);
                }
            }
            case REINSTATE -> {
                if ("ACTIVE".equals(target.status())) {
                    return new TransitionResult(TransitionOutcome.NO_OP, target, target);
                }
                if (!"SUSPENDED".equals(target.status())) {
                    return new TransitionResult(TransitionOutcome.CONFLICT, target, target);
                }
                int updatedRows = jdbc.update("""
                        UPDATE users
                           SET status = 'ACTIVE',
                               management_revision = management_revision + 1,
                               updated_at = statement_timestamp()
                         WHERE id = :id AND status = 'SUSPENDED' AND management_revision = :rev
                        """, Map.of("id", targetId, "rev", expectedRevision));
                if (updatedRows != 1) {
                    return new TransitionResult(TransitionOutcome.STALE_REVISION, target, target);
                }
            }
            case DELETE -> {
                if (!"ACTIVE".equals(target.status()) && !"SUSPENDED".equals(target.status())) {
                    return new TransitionResult(TransitionOutcome.CONFLICT, target, target);
                }
                if ("ACTIVE".equals(target.status()) && "SUPER_ADMIN".equals(target.role())
                        && countActiveByRole("SUPER_ADMIN") <= 1) {
                    return new TransitionResult(TransitionOutcome.CONFLICT, target, target);
                }
                int updatedRows = jdbc.update("""
                        UPDATE users
                           SET status = 'DELETED',
                               management_revision = management_revision + 1,
                               auth_generation = auth_generation + 1,
                               updated_at = statement_timestamp()
                         WHERE id = :id AND status IN ('ACTIVE', 'SUSPENDED') AND management_revision = :rev
                        """, Map.of("id", targetId, "rev", expectedRevision));
                if (updatedRows != 1) {
                    return new TransitionResult(TransitionOutcome.STALE_REVISION, target, target);
                }
            }
        }

        ManagedAccount updated = findManagedAccount(targetId)
                .orElseThrow(() -> new IllegalStateException("Updated account disappeared"));
        callback.recordAuditAndEvidence(target, updated, actorId);
        return new TransitionResult(TransitionOutcome.APPLIED, target, updated);
    }

    private List<ManagedAccountSummary> queryDirectoryBatch(DirectoryPosition after, int limit) {
        if (after == null) {
            return jdbc.query(DIRECTORY_SUMMARY_COLUMNS + " ORDER BY u.created_at ASC, u.id ASC LIMIT :limit",
                    Map.of("limit", limit), SUMMARY_MAPPER);
        }
        return jdbc.query(DIRECTORY_SUMMARY_COLUMNS
                        + " AND (u.created_at, u.id) > (:createdAt, :id) ORDER BY u.created_at ASC, u.id ASC LIMIT :limit",
                Map.of("createdAt", after.createdAt(), "id", after.id(), "limit", limit), SUMMARY_MAPPER);
    }

    private static DirectoryPage pageFromMatches(List<ManagedAccountSummary> matches, int size) {
        if (matches.size() <= size) {
            return new DirectoryPage(matches, Optional.empty());
        }
        List<ManagedAccountSummary> page = matches.subList(0, size);
        ManagedAccountSummary anchor = page.get(size - 1);
        return new DirectoryPage(page, Optional.of(new DirectoryPosition(anchor.createdAt(), anchor.id())));
    }
}
