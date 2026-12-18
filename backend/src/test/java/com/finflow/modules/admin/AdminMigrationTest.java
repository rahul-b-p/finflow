package com.finflow.modules.admin;

import com.finflow.core.crypto.CryptoUtils;
import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.database.Database;
import liquibase.database.DatabaseFactory;
import liquibase.database.jvm.JdbcConnection;
import liquibase.exception.LiquibaseException;
import liquibase.resource.ClassLoaderResourceAccessor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(AdminFixtures.OptIn.class)
class AdminMigrationTest {

    private static final String MASTER = "db/changelog/db.changelog-master.xml";
    private static final String THROUGH_RBAC = "db.changelog-through-rbac.xml";
    private static final String DEV_PII_KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    private static final int MODULE_4_CHANGESETS = 10;

    private static final List<String> ADMIN_TABLES = List.of(
            "admin_registration_decisions",
            "admin_registration_decisions_aud",
            "admin_lifecycle_actions",
            "admin_lifecycle_actions_aud",
            "admin_authentication_policy",
            "admin_authentication_policy_aud"
    );

    private static final List<String> APPEND_ONLY_TABLES = List.of(
            "users_aud",
            "federated_identities_aud",
            "user_totp_credentials_aud",
            "admin_registration_decisions",
            "admin_registration_decisions_aud",
            "admin_lifecycle_actions",
            "admin_lifecycle_actions_aud",
            "admin_authentication_policy_aud"
    );

    @Test
    void freshInstallSupportsCleanModule4RollbackAndReapplyAndPreservesSeeds() throws Exception {
        withIsolatedSchema((conn, schema) -> {
            migrate(conn, schema, MASTER);
            for (String table : ADMIN_TABLES) {
                assertThat(tableExists(conn, table)).as("table %s exists", table).isTrue();
            }
            assertThat(count(conn, "SELECT count(*) FROM rbac_privileges")).isEqualTo(24);
            assertThat(count(conn, "SELECT count(*) FROM rbac_default_privileges")).isEqualTo(2);
            assertThat(queryList(conn,
                    "SELECT privilege_code FROM rbac_role_privileges WHERE role_name = 'SUPER_ADMIN' AND privilege_code LIKE 'ADMIN:%' ORDER BY privilege_code"))
                    .hasSize(9);
            assertThat(queryList(conn,
                    "SELECT privilege_code FROM rbac_role_privileges WHERE role_name = 'ADMIN' AND privilege_code LIKE 'ADMIN:%' ORDER BY privilege_code"))
                    .containsExactlyInAnyOrder(
                            "ADMIN:ACCOUNT_DELETE",
                            "ADMIN:ACCOUNT_READ",
                            "ADMIN:ACCOUNT_REINSTATE",
                            "ADMIN:ACCOUNT_SUSPEND",
                            "ADMIN:AUDIT_READ",
                            "ADMIN:REGISTRATION_DECIDE",
                            "ADMIN:REGISTRATION_READ");
            assertThat(queryList(conn,
                    "SELECT privilege_code FROM rbac_role_privileges WHERE role_name = 'ADMIN' AND privilege_code = 'RBAC:ACCOUNT_APPROVAL_APPLY'"))
                    .containsExactly("RBAC:ACCOUNT_APPROVAL_APPLY");

            rollback(conn, schema, MASTER, MODULE_4_CHANGESETS);
            for (String table : ADMIN_TABLES) {
                assertThat(tableExists(conn, table)).as("table %s dropped after rollback", table).isFalse();
            }
            assertThat(count(conn, "SELECT count(*) FROM rbac_privileges")).isEqualTo(13);
            assertThat(tableExists(conn, "users")).isTrue();
            assertThat(tableExists(conn, "rbac_requests")).isTrue();

            migrate(conn, schema, MASTER);
            for (String table : ADMIN_TABLES) {
                assertThat(tableExists(conn, table)).as("table %s restored after reapply", table).isTrue();
            }
            assertThat(count(conn, "SELECT count(*) FROM rbac_privileges")).isEqualTo(24);
            assertThat(count(conn, "SELECT count(*) FROM rbac_default_privileges")).isEqualTo(2);
        });
    }

    @Test
    void module3UpgradeBackfillsLookupHashesPreservesLegacyEvidenceAndSupportsSafeEmptyEvidenceRollback() throws Exception {
        CryptoUtils.init(DEV_PII_KEY);
        withIsolatedSchema((conn, schema) -> {
            migrate(conn, schema, THROUGH_RBAC);

            UUID pendingId = insertUser(conn, CryptoUtils.encrypt("Applicant.One@Example.Test"), "PENDING_APPROVAL", "END_USER");
            UUID activeId = insertUser(conn, CryptoUtils.encrypt("Operator.One@Example.Test"), "ACTIVE", "ADMIN");
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("""
                        INSERT INTO users_aud (id, rev_type, diff_data, modified_by)
                        VALUES ('%s', 'INSERT', '{"email":{"old":null,"new":"[PII_MASKED]"}}', 'MIGRATION:initial')
                        """.formatted(pendingId));
                st.executeUpdate("""
                        INSERT INTO federated_identities_aud (id, rev_type, diff_data, modified_by)
                        VALUES ('%s', 'INSERT', '{"provider":{"old":null,"new":"GOOGLE"}}', 'MIGRATION:legacy-oidc')
                        """.formatted(UUID.randomUUID()));
                st.executeUpdate("""
                        INSERT INTO user_totp_credentials_aud (id, rev_type, diff_data, modified_by)
                        VALUES ('%s', 'INSERT', '{"secret":{"old":null,"new":"[SECRET_MASKED]"}}', 'MIGRATION:legacy-totp')
                        """.formatted(UUID.randomUUID()));
            }

            migrate(conn, schema, MASTER);

            // Email blind-index column created and backfilled; legacy evidence & defaults untouched
            assertThat(count(conn, "SELECT count(*) FROM users WHERE email_lookup_hash IS NULL")).isZero();
            assertThat(count(conn, "SELECT count(*) FROM users_aud WHERE modified_by = 'MIGRATION:initial'")).isEqualTo(1);
            assertThat(count(conn, "SELECT count(*) FROM federated_identities_aud WHERE modified_by = 'MIGRATION:legacy-oidc'")).isEqualTo(1);
            assertThat(count(conn, "SELECT count(*) FROM user_totp_credentials_aud WHERE modified_by = 'MIGRATION:legacy-totp'")).isEqualTo(1);
            assertThat(count(conn, "SELECT count(*) FROM rbac_default_privileges")).isEqualTo(2);
            assertThat(count(conn, "SELECT count(*) FROM admin_registration_decisions")).isZero();

            // Verify append-only enforcement across all protected evidence & audit tables
            for (String table : APPEND_ONLY_TABLES) {
                String updateCol = switch (table) {
                    case "admin_registration_decisions" -> "outcome";
                    case "admin_lifecycle_actions" -> "action";
                    default -> "rev_type";
                };
                assertSqlState55000(conn, "DELETE FROM " + table);
                assertSqlState55000(conn, "UPDATE " + table + " SET " + updateCol + " = " + updateCol + " WHERE false");
                assertSqlState55000(conn, "TRUNCATE TABLE " + table);
            }

            // Roll back all 10 Module 4 changesets before any Module 4 evidence exists -> succeeds cleanly
            rollback(conn, schema, MASTER, MODULE_4_CHANGESETS);
            for (String table : ADMIN_TABLES) {
                assertThat(tableExists(conn, table)).isFalse();
            }
            assertThat(count(conn, "SELECT count(*) FROM users")).isEqualTo(2);
            assertThat(count(conn, "SELECT count(*) FROM users_aud WHERE modified_by = 'MIGRATION:initial'")).isEqualTo(1);

            // Reapply upgrade cleanly
            migrate(conn, schema, MASTER);
            assertThat(count(conn, "SELECT count(*) FROM users WHERE email_lookup_hash IS NOT NULL")).isEqualTo(2);
            assertThat(activeId).isNotNull();
        });
    }

    @Test
    void collisionPreflightAbortsUpgradeOnDuplicateNormalizedEmailsAndGuardedRollbackRefusesNonEmptyEvidence() throws Exception {
        CryptoUtils.init(DEV_PII_KEY);
        withIsolatedSchema((conn, schema) -> {
            migrate(conn, schema, THROUGH_RBAC);
            insertUser(conn, CryptoUtils.encrypt("Collide@Example.Test"), "ACTIVE", "END_USER");
            insertUser(conn, CryptoUtils.encrypt("  collide@example.test  "), "PENDING_APPROVAL", "END_USER");

            assertThatThrownBy(() -> migrate(conn, schema, MASTER))
                    .isInstanceOf(LiquibaseException.class)
                    .hasMessageContaining("duplicate normalized email detected");
        });

        withIsolatedSchema((conn, schema) -> {
            migrate(conn, schema, MASTER);
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("""
                        INSERT INTO admin_authentication_policy_aud (entity_id, rev_type, modified_by, diff_data)
                        VALUES ('1', 'INSERT', 'v1:guardcheck', '{"after":{"two_factor_mode":"REQUIRED"}}'::jsonb)
                        """);
            }
            assertThatThrownBy(() -> rollback(conn, schema, MASTER, 1))
                    .isInstanceOf(LiquibaseException.class)
                    .hasMessageContaining("admin_authentication_policy_aud");
        });
    }

    @FunctionalInterface
    private interface SchemaTask {
        void run(Connection conn, String schema) throws Exception;
    }

    private static void withIsolatedSchema(SchemaTask task) throws Exception {
        String url = required("ADMIN_TEST_JDBC_URL");
        String user = required("ADMIN_TEST_DB_USERNAME");
        String pass = required("ADMIN_TEST_DB_PASSWORD");
        String schema = "admin_mig_" + UUID.randomUUID().toString().replace("-", "");
        try (Connection adminConn = DriverManager.getConnection(url, user, pass);
             Statement st = adminConn.createStatement()) {
            st.execute("CREATE SCHEMA " + schema);
        }
        try (Connection conn = DriverManager.getConnection(url + "?currentSchema=" + schema, user, pass)) {
            task.run(conn, schema);
        } finally {
            try (Connection adminConn = DriverManager.getConnection(url, user, pass);
                 Statement st = adminConn.createStatement()) {
                st.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
            }
        }
    }

    private static void migrate(Connection conn, String schema, String changelog) throws Exception {
        Database database = DatabaseFactory.getInstance().findCorrectDatabaseImplementation(new JdbcConnection(conn));
        database.setDefaultSchemaName(schema);
        database.setLiquibaseSchemaName(schema);
        new Liquibase(changelog, new ClassLoaderResourceAccessor(), database).update(new Contexts(), new LabelExpression());
        conn.setAutoCommit(true);
    }

    private static void rollback(Connection conn, String schema, String changelog, int count) throws Exception {
        Database database = DatabaseFactory.getInstance().findCorrectDatabaseImplementation(new JdbcConnection(conn));
        database.setDefaultSchemaName(schema);
        database.setLiquibaseSchemaName(schema);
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

    private static List<String> queryList(Connection conn, String sql) throws SQLException {
        List<String> rows = new ArrayList<>();
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) {
                rows.add(rs.getString(1));
            }
        }
        return rows;
    }

    private static UUID insertUser(Connection conn, String encryptedEmail, String status, String role) throws SQLException {
        UUID id = UUID.randomUUID();
        try (PreparedStatement ps = conn.prepareStatement("""
                INSERT INTO users (id, email, password_hash, first_name, last_name, status)
                VALUES (?, ?, 'hash', 'First', 'Last', ?)
                """)) {
            ps.setObject(1, id);
            ps.setString(2, encryptedEmail);
            ps.setString(3, status);
            ps.executeUpdate();
        }
        try (PreparedStatement ps = conn.prepareStatement("INSERT INTO user_roles (user_id, role_name) VALUES (?, ?)")) {
            ps.setObject(1, id);
            ps.setString(2, role);
            ps.executeUpdate();
        }
        return id;
    }

    private static void assertSqlState55000(Connection conn, String sql) {
        assertThatThrownBy(() -> {
            try (Statement st = conn.createStatement()) {
                st.execute(sql);
            }
        }).isInstanceOf(SQLException.class)
                .satisfies(ex -> assertThat(((SQLException) ex).getSQLState()).isEqualTo("55000"));
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " must be configured");
        }
        return value;
    }
}
