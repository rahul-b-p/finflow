package com.finflow.core.migration;

import liquibase.Contexts;
import liquibase.LabelExpression;
import liquibase.Liquibase;
import liquibase.database.Database;
import liquibase.database.DatabaseFactory;
import liquibase.database.jvm.JdbcConnection;
import liquibase.resource.ClassLoaderResourceAccessor;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.sql.Connection;
import java.sql.DriverManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

class LiquibaseRollbackTest {

    @Test
    @DisplayName("Applies all changelogs and rolls them back cleanly on H2")
    void shouldExecuteMigrationAndRollback() {
        JdbcDataSource dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:liquibase_test;DB_CLOSE_DELAY=-1;MODE=PostgreSQL");
        dataSource.setUser("sa");
        dataSource.setPassword("");

        assertThatCode(() -> {
            try (Connection connection = dataSource.getConnection()) {
                verifyUpdateRollbackUpdate(connection);
            }
        }).doesNotThrowAnyException();
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "LIQUIBASE_TEST_JDBC_URL", matches = "jdbc:postgresql:.*")
    @DisplayName("Applies all changelogs and rolls them back cleanly on PostgreSQL")
    void shouldExecuteMigrationAndRollbackOnPostgresql() {
        String url = System.getenv("LIQUIBASE_TEST_JDBC_URL");
        String user = System.getenv().getOrDefault("LIQUIBASE_TEST_USERNAME", "finflow_user");
        String pass = System.getenv().getOrDefault("LIQUIBASE_TEST_PASSWORD", "finflow_secret");

        assertThatCode(() -> {
            try (Connection connection = DriverManager.getConnection(url, user, pass)) {
                verifyUpdateRollbackUpdate(connection);
                try (var tables = connection.getMetaData().getTables(null, connection.getSchema(),
                        "admin_authentication_policy", new String[]{"TABLE"})) {
                    assertThat(tables.next()).as("authentication policy table restored after rollback").isTrue();
                }
            }
        }).doesNotThrowAnyException();
    }

    private static void verifyUpdateRollbackUpdate(Connection connection) throws Exception {
        Database database = DatabaseFactory.getInstance()
                .findCorrectDatabaseImplementation(new JdbcConnection(connection));
        Liquibase liquibase = new Liquibase(
                "db/changelog/db.changelog-master.xml",
                new ClassLoaderResourceAccessor(),
                database
        );
        liquibase.update(new Contexts(), new LabelExpression());
        liquibase.rollback(4, new Contexts(), new LabelExpression());
        liquibase.update(new Contexts(), new LabelExpression());
    }
}
