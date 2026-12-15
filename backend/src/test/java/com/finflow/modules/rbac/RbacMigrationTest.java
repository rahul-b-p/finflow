package com.finflow.modules.rbac;

import com.finflow.modules.rbac.RbacTestSupport.DisposableServices;
import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.database.Database;
import liquibase.database.DatabaseFactory;
import liquibase.database.jvm.JdbcConnection;
import liquibase.exception.LiquibaseException;
import liquibase.resource.ClassLoaderResourceAccessor;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RbacMigrationTest {

    private static final String MASTER = "db/changelog/db.changelog-master.xml";
    private static final String V1_0_0 = "db/changelog/v1.0.0/db.changelog-v1.0.0.xml";
    private static final List<String> RBAC_TABLES = List.of(
            "rbac_privileges",
            "rbac_role_privileges",
            "rbac_default_policy",
            "rbac_default_privileges",
            "rbac_member_grants",
            "rbac_requests",
            "rbac_privileges_aud",
            "rbac_role_privileges_aud",
            "rbac_default_policy_aud",
            "rbac_default_privileges_aud",
            "rbac_member_grants_aud",
            "rbac_requests_aud",
            "user_roles_aud"
    );
    private static final List<String> PROTECTED_AUDIT_TABLES = List.of(
            "rbac_privileges_aud",
            "rbac_role_privileges_aud",
            "rbac_default_policy_aud",
            "rbac_default_privileges_aud",
            "rbac_member_grants_aud",
            "rbac_requests_aud",
            "user_roles_aud",
            "users_aud"
    );

    @Test
    void freshInstallSupportsDataBeforeSchemaRollbackAndCleanReapply() throws Exception {
        try (var pg = DisposableServices.startPostgresOnly();
             Connection conn = connect(pg)) {
            migrate(conn, MASTER);
            for (String table : RBAC_TABLES) {
                assertThat(tableExists(conn, table)).as("table %s exists", table).isTrue();
            }
            assertThat(count(conn, "SELECT count(*) FROM rbac_privileges")).isEqualTo(13);
            assertThat(count(conn, "SELECT count(*) FROM rbac_default_privileges")).isEqualTo(2);

            // Seed a request + request grant to confirm data rollback removes dependent grants before schema rollback.
            UUID requester = insertUser(conn, "fresh@rbac.test", "ACTIVE");
            UUID reviewer = insertUser(conn, "fresh-rev@rbac.test", "ACTIVE");
            UUID reqId = UUID.randomUUID();
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO rbac_requests (id, requester_id, privilege_code, reason, status, reviewer_id, decided_at)
                    VALUES (?, ?, 'RBAC:FEATURE_READ', 'enc', 'APPROVED', ?, CURRENT_TIMESTAMP)
                    """)) {
                ps.setObject(1, reqId);
                ps.setObject(2, requester);
                ps.setObject(3, reviewer);
                ps.executeUpdate();
            }
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO rbac_member_grants (account_id, privilege_code, origin, request_id)
                    VALUES (?, 'RBAC:FEATURE_READ', 'REQUEST', ?)
                    """)) {
                ps.setObject(1, requester);
                ps.setObject(2, reqId);
                ps.executeUpdate();
            }

            rollback(conn, MASTER, 4);
            for (String table : RBAC_TABLES) {
                assertThat(tableExists(conn, table)).as("table %s dropped after rollback", table).isFalse();
            }
            assertThat(tableExists(conn, "users")).isTrue();
            assertThat(tableExists(conn, "user_roles")).isTrue();

            migrate(conn, MASTER);
            for (String table : RBAC_TABLES) {
                assertThat(tableExists(conn, table)).as("table %s restored after reapply", table).isTrue();
            }
            assertThat(count(conn, "SELECT count(*) FROM rbac_privileges")).isEqualTo(13);
            assertThat(count(conn, "SELECT count(*) FROM rbac_default_privileges")).isEqualTo(2);
        }
    }

    @Test
    void upgradeFromModule2BackfillsOnlyActiveEndUsersAndRollsBackWithoutLosingLegacyState() throws Exception {
        try (var pg = DisposableServices.startPostgresOnly();
             Connection conn = connect(pg)) {
            migrate(conn, V1_0_0);

            UUID activeMember = insertUserWithRole(conn, "active-member@rbac.test", "ACTIVE", "END_USER");
            UUID pendingMember = insertUserWithRole(conn, "pending-member@rbac.test", "PENDING_APPROVAL", "END_USER");
            UUID admin = insertUserWithRole(conn, "legacy-admin@rbac.test", "ACTIVE", "ADMIN");
            UUID superAdmin = insertUserWithRole(conn, "legacy-super@rbac.test", "ACTIVE", "SUPER_ADMIN");

            migrate(conn, MASTER);

            assertThat(queryStrings(conn,
                    "SELECT privilege_code FROM rbac_member_grants WHERE account_id = ? ORDER BY privilege_code",
                    activeMember))
                    .containsExactly("RBAC:FEATURE_READ", "RBAC:REQUEST_CREATE");
            assertThat(countForUuid(conn,
                    "SELECT count(*) FROM rbac_member_grants_aud WHERE entity_id LIKE ? AND modified_by = 'MIGRATION:v1.1.0-003'",
                    activeMember.toString() + "/%")).isEqualTo(2);

            for (UUID untouched : List.of(pendingMember, admin, superAdmin)) {
                assertThat(countForUuid(conn,
                        "SELECT count(*) FROM rbac_member_grants WHERE account_id = ?", untouched))
                        .isZero();
            }

            rollback(conn, MASTER, 4);
            for (String table : RBAC_TABLES) {
                assertThat(tableExists(conn, table)).isFalse();
            }
            assertThat(count(conn, "SELECT count(*) FROM user_roles")).isEqualTo(4);

            migrate(conn, MASTER);
            assertThat(countForUuid(conn,
                    "SELECT count(*) FROM rbac_member_grants WHERE account_id = ?", activeMember))
                    .isEqualTo(2);
        }
    }

    @Test
    void ambiguousLegacyRolesFailPreflightWithoutPartialSchemaChanges() throws Exception {
        try (var pg = DisposableServices.startPostgresOnly();
             Connection conn = connect(pg)) {
            migrate(conn, V1_0_0);
            UUID ambiguous = insertUser(conn, "multi-role@rbac.test", "ACTIVE");
            assignRole(conn, ambiguous, "END_USER");
            assignRole(conn, ambiguous, "ADMIN");

            assertThatThrownBy(() -> migrate(conn, MASTER))
                    .isInstanceOf(LiquibaseException.class)
                    .hasMessageContaining("RBAC preflight failed");
            for (String table : RBAC_TABLES) {
                assertThat(tableExists(conn, table)).isFalse();
            }
        }

        try (var pg = DisposableServices.startPostgresOnly();
             Connection conn = connect(pg)) {
            migrate(conn, V1_0_0);
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("INSERT INTO roles (name, description) VALUES ('CUSTOM_ROLE', 'Unsupported')");
            }
            insertUserWithRole(conn, "custom-role@rbac.test", "ACTIVE", "CUSTOM_ROLE");

            assertThatThrownBy(() -> migrate(conn, MASTER))
                    .isInstanceOf(LiquibaseException.class)
                    .hasMessageContaining("RBAC preflight failed");
            for (String table : RBAC_TABLES) {
                assertThat(tableExists(conn, table)).isFalse();
            }
        }
    }

    @Test
    void auditShadowsAreAppendOnlyCatalogIsMigrationOnlyAndAuditFailureAbortsTransaction() throws Exception {
        try (var pg = DisposableServices.startPostgresOnly();
             Connection conn = connect(pg)) {
            migrate(conn, MASTER);

            for (String shadow : PROTECTED_AUDIT_TABLES) {
                assertSqlState55000(conn, "UPDATE " + shadow + " SET rev_type = 'DELETE'");
                assertSqlState55000(conn, "DELETE FROM " + shadow);
                assertSqlState55000(conn, "TRUNCATE TABLE " + shadow);
            }
            assertSqlState55000(conn,
                    "INSERT INTO rbac_privileges (code, label, default_eligible, requestable) VALUES ('TEST:RUNTIME', 'Nope', false, false)");
            assertSqlState55000(conn, "UPDATE rbac_privileges SET label = 'Mutated'");
            assertSqlState55000(conn, "DELETE FROM rbac_privileges WHERE code = 'RBAC:SELF_READ'");

            UUID member = insertUserWithRole(conn, "tx-member@rbac.test", "ACTIVE", "END_USER");
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement insertGrant = conn.prepareStatement("""
                        INSERT INTO rbac_member_grants (account_id, privilege_code, origin, baseline_revision)
                        VALUES (?, 'RBAC:FEATURE_READ', 'BASELINE', 1)
                        """)) {
                    insertGrant.setObject(1, member);
                    insertGrant.executeUpdate();
                }
                // Invalid diff_data (array instead of object) fails shadow constraint and aborts transaction.
                try (PreparedStatement badAudit = conn.prepareStatement("""
                        INSERT INTO rbac_member_grants_aud (entity_id, rev_type, modified_by, diff_data)
                        VALUES (?, 'INSERT', 'actor', '[]'::jsonb)
                        """)) {
                    badAudit.setString(1, member + "/RBAC:FEATURE_READ");
                    assertThatThrownBy(badAudit::executeUpdate).isInstanceOf(SQLException.class);
                }
                conn.rollback();
            } finally {
                conn.setAutoCommit(true);
            }
            assertThat(countForUuid(conn, "SELECT count(*) FROM rbac_member_grants WHERE account_id = ?", member)).isZero();
        }
    }

    private static Connection connect(DisposableServices pg) throws SQLException {
        return DriverManager.getConnection(pg.jdbcUrl(), pg.username(), pg.password());
    }

    private static void migrate(Connection conn, String changelog) throws Exception {
        Database database = DatabaseFactory.getInstance().findCorrectDatabaseImplementation(new JdbcConnection(conn));
        new Liquibase(changelog, new ClassLoaderResourceAccessor(), database).update(new Contexts(), new LabelExpression());
        conn.setAutoCommit(true);
    }

    private static void rollback(Connection conn, String changelog, int count) throws Exception {
        Database database = DatabaseFactory.getInstance().findCorrectDatabaseImplementation(new JdbcConnection(conn));
        new Liquibase(changelog, new ClassLoaderResourceAccessor(), database).rollback(count, new Contexts(), new LabelExpression());
        conn.setAutoCommit(true);
    }

    private static boolean tableExists(Connection conn, String table) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("""
                SELECT 1 FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_name = ?
                """)) {
            ps.setString(1, table);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private static long count(Connection conn, String sql) throws SQLException {
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static long countForUuid(Connection conn, String sql, Object arg) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setObject(1, arg);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    private static List<String> queryStrings(Connection conn, String sql, UUID arg) throws SQLException {
        List<String> rows = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setObject(1, arg);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(rs.getString(1));
                }
            }
        }
        return rows;
    }

    private static UUID insertUser(Connection conn, String email, String status) throws SQLException {
        UUID id = UUID.randomUUID();
        try (PreparedStatement ps = conn.prepareStatement("""
                INSERT INTO users (id, email, password_hash, first_name, last_name, status)
                VALUES (?, ?, 'hash', 'First', 'Last', ?)
                """)) {
            ps.setObject(1, id);
            ps.setString(2, email);
            ps.setString(3, status);
            ps.executeUpdate();
        }
        return id;
    }

    private static UUID insertUserWithRole(Connection conn, String email, String status, String role) throws SQLException {
        UUID id = insertUser(conn, email, status);
        assignRole(conn, id, role);
        return id;
    }

    private static void assignRole(Connection conn, UUID userId, String role) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("INSERT INTO user_roles (user_id, role_name) VALUES (?, ?)")) {
            ps.setObject(1, userId);
            ps.setString(2, role);
            ps.executeUpdate();
        }
    }

    private static void assertSqlState55000(Connection conn, String sql) {
        assertThatThrownBy(() -> {
            try (Statement st = conn.createStatement()) {
                st.execute(sql);
            }
        }).isInstanceOf(SQLException.class)
                .satisfies(ex -> assertThat(((SQLException) ex).getSQLState()).isEqualTo("55000"));
    }
}
