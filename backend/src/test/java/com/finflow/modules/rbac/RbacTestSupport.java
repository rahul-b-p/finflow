package com.finflow.modules.rbac;

import com.finflow.core.security.IdObfuscationService;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.service.SessionService;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import com.zaxxer.hikari.HikariDataSource;
import org.springframework.beans.factory.ObjectProvider;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.liquibase.LiquibaseDataSource;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestComponent;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.file.Files;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;


@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("rbac-test")
@ContextConfiguration(initializers = RbacTestSupport.Infrastructure.class)
@Import(RbacTestSupport.Fixtures.class)
public abstract class RbacTestSupport {

    public static final String FIXTURE_ACTION = "/api/test/rbac/fixture-action";
    public static final Capability REQUESTABLE_CAPABILITY =
            new Capability("TEST:RBAC_FIXTURE_USE", "Synthetic RBAC fixture", false, true);

    public record Capability(String code, String label, boolean defaultEligible, boolean requestable) {}

    public record Bearer(String authorization, String sessionId, String sessionEncryptionKey) {}

    @Autowired protected SessionService sessions;
    @Autowired private IdObfuscationService ids;
    @Autowired private JwtTokenProvider tokens;
    @Autowired private JdbcTemplate fixtureJdbc;
    @Autowired private PlatformTransactionManager transactions;

    /** Issues a real JWT and Redis session for an already provisioned account, without changing account state. */
    protected Bearer bearer(UUID accountId, String email, List<String> snapshotRoles) {
        var session = sessions.createSession(accountId, "ACTIVE", snapshotRoles, "127.0.0.1", "RBAC integration test");
        String subject = ids.obfuscate(accountId, session.sessionEncryptionKey());
        String jwt = tokens.generateAccessToken(subject, email, snapshotRoles, session.sessionId());
        return new Bearer("Bearer " + jwt, session.sessionId(), session.sessionEncryptionKey());
    }

    protected void registerRequestableCapability() {
        var capability = REQUESTABLE_CAPABILITY;
        // Like a catalog migration, keep the trigger override and insert in one transaction on the disposable DB.
        new TransactionTemplate(transactions).executeWithoutResult(transaction -> {
            fixtureJdbc.execute("ALTER TABLE rbac_privileges DISABLE TRIGGER rbac_catalog_migration_only");
            fixtureJdbc.update("""
                    INSERT INTO rbac_privileges (code, label, default_eligible, requestable)
                    VALUES (?, ?, ?, ?) ON CONFLICT (code) DO NOTHING
                    """, capability.code(), capability.label(), capability.defaultEligible(), capability.requestable());
            fixtureJdbc.execute("ALTER TABLE rbac_privileges ENABLE ALWAYS TRIGGER rbac_catalog_migration_only");
        });
    }
    @FunctionalInterface
    public interface LivePrivilegeCheck {
        boolean allows(Authentication authentication, String code);
    }

    public record FixtureAuthorization(LivePrivilegeCheck check) {
        public boolean allows(Authentication authentication) {
            return check.allows(authentication, REQUESTABLE_CAPABILITY.code());
        }
    }

    @TestComponent
    @RestController
    public static class FixtureAction {
        @PostMapping(FIXTURE_ACTION)
        @PreAuthorize("isAuthenticated() and @rbacFixtureAuthorization.allows(authentication)")
        @ResponseStatus(HttpStatus.NO_CONTENT)
        public void execute() {}
    }

    @TestConfiguration(proxyBeanMethods = false)
    @Import(FixtureAction.class)
    static class Fixtures {
        @Bean
        FixtureAuthorization rbacFixtureAuthorization(ObjectProvider<LivePrivilegeCheck> checks,
                                                       RbacPrivilegeEvaluator evaluator) {
            return new FixtureAuthorization(checks.getIfAvailable(() -> evaluator::allows));
        }

        // Explicit data source for both JPA and Liquibase, regardless of external database properties.
        @Bean(destroyMethod = "close")
        @LiquibaseDataSource
        HikariDataSource rbacDataSource(DisposableServices services) {
            var dataSource = new HikariDataSource();
            dataSource.setDriverClassName("org.postgresql.Driver");
            dataSource.setJdbcUrl("jdbc:postgresql://127.0.0.1:" + services.postgresPort + "/rbac_test");
            dataSource.setUsername("rbac_test");
            dataSource.setPassword(services.password);
            return dataSource;
        }

    }

    public static class Infrastructure implements ApplicationContextInitializer<GenericApplicationContext> {
        @Override
        public void initialize(GenericApplicationContext context) {
            var services = DisposableServices.start();
            var beans = context.getDefaultListableBeanFactory();
            beans.registerSingleton("rbacServices", services);
            beans.registerDisposableBean("rbacServices", services::close);
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("disposableRbacRedis", Map.of(
                    "spring.data.redis.host", "127.0.0.1",
                    "spring.data.redis.port", services.redisPort,
                    "spring.data.redis.password", services.password)));
        }
    }

    /** One fresh, loopback-only pair per Spring context, without requiring a new Maven dependency. */
    static final class DisposableServices implements AutoCloseable {
        private final List<String> containers = new ArrayList<>();
        private final String password = UUID.randomUUID().toString();
        private int postgresPort;
        private int redisPort;

        static DisposableServices start() {
            return launch(true);
        }

        static DisposableServices startPostgresOnly() {
            return launch(false);
        }

        private static DisposableServices launch(boolean includeRedis) {
            var services = new DisposableServices();
            try {
                String postgres = services.startContainer("postgres:15-alpine", 5432, List.of(
                        "--tmpfs", "/var/lib/postgresql/data",
                        "-e", "POSTGRES_DB=rbac_test", "-e", "POSTGRES_USER=rbac_test",
                        "-e", "POSTGRES_PASSWORD=" + services.password,
                        "--health-cmd", "pg_isready -h 127.0.0.1 -U rbac_test -d rbac_test"), List.of());
                services.postgresPort = readyPort(postgres, 5432);
                if (includeRedis) {
                    String redis = services.startContainer("redis:7-alpine", 6379, List.of(
                            "--tmpfs", "/data", "-e", "REDISCLI_AUTH=" + services.password,
                            "--health-cmd", "redis-cli ping | grep -qx PONG"),
                            List.of("redis-server", "--save", "", "--appendonly", "no", "--requirepass", services.password));
                    services.redisPort = readyPort(redis, 6379);
                }
                return services;
            } catch (RuntimeException failure) {
                try {
                    services.close();
                } catch (RuntimeException cleanupFailure) {
                    failure.addSuppressed(cleanupFailure);
                }
                throw new IllegalStateException("RBAC tests require fresh PostgreSQL 15 and Redis 7 containers. "
                        + "Ensure the local Docker daemon and CLI are available and the images can be pulled. "
                        + "Shared services and H2 are not supported.", failure);
            }
        }

        String jdbcUrl() {
            return "jdbc:postgresql://127.0.0.1:" + postgresPort + "/rbac_test";
        }

        String username() {
            return "rbac_test";
        }

        String password() {
            return password;
        }

        int redisPort() {
            return redisPort;
        }

        private String startContainer(String image, int port, List<String> options, List<String> command) {
            var args = new ArrayList<>(List.of("run", "--rm", "--detach", "--quiet", "--publish", "127.0.0.1::" + port,
                    "--health-interval", "1s", "--health-timeout", "2s", "--health-retries", "30"));
            args.addAll(options);
            args.add(image);
            args.addAll(command);
            String id = docker(Duration.ofMinutes(2), args.toArray(String[]::new));
            containers.add(id);
            return id;
        }

        private static int readyPort(String id, int port) {
            long deadline = System.nanoTime() + Duration.ofSeconds(40).toNanos();
            do {
                String state = docker(Duration.ofSeconds(5), "inspect", "--format", "{{.State.Health.Status}}", id);
                if ("healthy".equals(state)) {
                    String binding = docker(Duration.ofSeconds(5), "port", id, port + "/tcp");
                    if (!binding.matches("127\\.0\\.0\\.1:[0-9]+")) {
                        throw new IllegalStateException("Expected a loopback-only Docker binding, got: " + binding);
                    }
                    return Integer.parseInt(binding.substring(binding.lastIndexOf(':') + 1));
                }
                if ("unhealthy".equals(state)) break;
                try {
                    Thread.sleep(200);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("Interrupted waiting for an RBAC test container", e);
                }
            } while (System.nanoTime() < deadline);
            throw new IllegalStateException("RBAC test container did not become healthy: " + id + " (port " + port + ")");
        }

        private static String docker(Duration timeout, String... args) {
            var command = new ArrayList<>(List.of("docker", "--host", "unix:///var/run/docker.sock"));
            command.addAll(List.of(args));
            try {
                var output = Files.createTempFile("finflow-rbac-docker-", ".log");
                try {
                    Process process = new ProcessBuilder(command).redirectErrorStream(true)
                            .redirectOutput(output.toFile()).start();
                    try {
                        if (!process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                            throw new IllegalStateException("Docker " + args[0] + " timed out after " + timeout);
                        }
                        String result = Files.readString(output).strip();
                        if (process.exitValue() != 0) {
                            throw new IllegalStateException("Docker " + args[0] + " failed: " + result);
                        }
                        return result;
                    } finally {
                        if (process.isAlive()) process.destroyForcibly();
                    }
                } finally {
                    Files.deleteIfExists(output);
                }
            } catch (IOException e) {
                throw new IllegalStateException("Cannot run Docker " + args[0], e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted running Docker " + args[0], e);
            }
        }

        @Override
        public void close() {
            RuntimeException failure = null;
            for (String id : containers) {
                try {
                    docker(Duration.ofSeconds(10), "rm", "--force", "--volumes", id);
                } catch (RuntimeException e) {
                    if (failure == null) failure = e;
                    else failure.addSuppressed(e);
                }
            }
            if (failure != null) throw failure;
        }
    }
}
