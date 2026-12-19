package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.core.security.JwtAuthenticationFilter;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.service.SessionService;
import com.finflow.modules.foundation.repository.UserRepository;
import com.finflow.modules.rbac.service.AccountApprovalService;
import com.finflow.modules.rbac.service.RoleAssignmentService;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.liquibase.LiquibaseDataSource;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.MockMvcPrint;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.security.SecureRandom;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Extend for individually runnable Admin story tests; no fixture web endpoints are installed. */
@SpringBootTest(properties = {
        "spring.jpa.hibernate.ddl-auto=validate",
        "spring.liquibase.enabled=true",
        "spring.liquibase.change-log=classpath:db/changelog/db.changelog-master.xml",
        "finflow.auth.google.client-id=admin-test-client",
        "finflow.auth.google.client-secret=admin-test-secret",
        "finflow.auth.google.redirect-uri=http://localhost:5173/oauth2/google/callback",
        "finflow.auth.password-reset.mail.smtp-host=",
        "finflow.security.jwt.issuer=https://admin.example.test",
        "finflow.security.seed.super-admin.email=" + AdminFixtures.ADMIN_EMAIL,
        "finflow.security.seed.super-admin.password=" + AdminFixtures.PASSWORD,
        "finflow.security.seed.super-admin.first-name=Test",
        "finflow.security.seed.super-admin.last-name=Operator",
        "finflow.security.seed.super-admin.phone=+1234567890"
})
@AutoConfigureMockMvc(print = MockMvcPrint.NONE)
@ActiveProfiles("admin-test")
@ExtendWith(AdminFixtures.OptIn.class)
@Import(AdminFixtures.Database.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
abstract class AdminFixtures {
    static final String ADMIN_EMAIL = "bootstrap@admin.example.test";
    static final String PASSWORD = "AdminFixtureOnly123!";
    static final String AUTH = "/api/v1/auth";
    private static final String JWT_SIGNING_KEY = generateFixtureKey();
    private static final String PII_KEY = generateFixtureKey();

    @Autowired protected MockMvc mvc;
    @Autowired protected ObjectMapper json;
    @Autowired protected SessionService sessions;
    @Autowired private UserRepository users;
    @Autowired private JwtTokenProvider tokens;
    @Autowired private JwtAuthenticationFilter authenticationFilter;
    @Autowired private AccountApprovalService approvals;
    @Autowired private RoleAssignmentService roles;
    private final Set<UUID> signedInAccounts = new HashSet<>();

    protected record Account(UUID id, String email) {}

    protected record Session(String accessToken, String refreshToken, String id) {
        public String authorization() {
            return "Bearer " + accessToken;
        }

        @Override
        public String toString() {
            return "Session[credentials redacted]";
        }
    }

    @DynamicPropertySource
    static void fixtureProperties(DynamicPropertyRegistry registry) {
        registry.add("finflow.security.jwt.secret", () -> JWT_SIGNING_KEY);
        registry.add("finflow.security.pii-encryption-key", () -> PII_KEY);
        String host = required("ADMIN_TEST_REDIS_HOST");
        String port = required("ADMIN_TEST_REDIS_PORT");
        registry.add("spring.data.redis.host", () -> host);
        registry.add("spring.data.redis.port", () -> port);
        registry.add("spring.data.redis.password", () -> System.getenv().getOrDefault("ADMIN_TEST_REDIS_PASSWORD", ""));
    }

    private static String generateFixtureKey() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    protected Account registerApplicant() throws Exception {
        return registerApplicant("Synthetic", "Applicant");
    }

    protected Account registerApplicant(String firstName, String lastName) throws Exception {
        String email = "applicant-" + UUID.randomUUID() + "@admin.example.test";
        mvc.perform(post(AUTH + "/register").contentType(APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("email", email, "password", PASSWORD,
                                "firstName", firstName, "lastName", lastName))))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.status").value("PENDING_APPROVAL"));
        return account(email);
    }

    protected Session superAdmin() throws Exception {
        return signIn(account(ADMIN_EMAIL));
    }

    protected Account provisionReviewer(Session superAdmin) throws Exception {
        Account reviewer = registerApplicant();
        approve(superAdmin, reviewer);
        assertThat(assignRole(superAdmin, reviewer, "END_USER", "ADMIN")).isEqualTo("ADMIN");
        return reviewer;
    }

    protected String assignRole(Session operator, Account target, String expectedRole, String role) throws Exception {
        return as(operator, () -> roles.assign(target.id(), expectedRole, role));
    }

    protected void approve(Session reviewer, Account applicant) throws Exception {
        assertThat(as(reviewer, () -> approvals.approvePendingEndUser(applicant.id())))
                .isEqualTo(AccountApprovalService.Result.ACTIVATED);
    }

    protected ResultActions login(Account account) throws Exception {
        signedInAccounts.add(account.id());
        return mvc.perform(post(AUTH + "/login").contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("email", account.email(), "password", PASSWORD))));
    }

    protected Session signIn(Account account) throws Exception {
        var response = login(account).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("AUTHENTICATED"))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty()).andReturn().getResponse();
        var body = json.readTree(response.getContentAsString(UTF_8));
        String accessToken = body.get("accessToken").asText();
        return new Session(accessToken, body.get("refreshToken").asText(), tokens.getSessionIdFromToken(accessToken));
    }

    private Account account(String email) {
        return new Account(users.findUserByEmail(email).orElseThrow().getId(), email);
    }

    // Approval has no HTTP route yet. Authenticate its service call using the actual bearer filter.
    private <T> T as(Session session, Supplier<T> action) throws Exception {
        var request = new MockHttpServletRequest();
        request.addHeader(AUTHORIZATION, session.authorization());
        var result = new AtomicReference<T>();
        var previous = SecurityContextHolder.getContext();
        SecurityContextHolder.setContext(SecurityContextHolder.createEmptyContext());
        try {
            authenticationFilter.doFilter(request, new MockHttpServletResponse(), (req, res) -> {
                assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
                result.set(action.get());
            });
            return result.get();
        } finally {
            SecurityContextHolder.setContext(previous);
        }
    }

    @AfterEach
    void revokeFixtureSessions() {
        signedInAccounts.forEach(sessions::revokeUserSessions);
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " must point to explicitly configured disposable Admin test services");
        }
        return value;
    }

    static class OptIn implements ExecutionCondition {
        @Override
        public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
            return "true".equals(System.getenv("FINFLOW_ADMIN_INTEGRATION"))
                    ? ConditionEvaluationResult.enabled("Admin acceptance services explicitly enabled")
                    : ConditionEvaluationResult.disabled("Set FINFLOW_ADMIN_INTEGRATION=true for disposable Admin acceptance services");
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class Database {
        @Bean
        DisposableSchema adminTestSchema() throws SQLException {
            String url = required("ADMIN_TEST_JDBC_URL");
            if (!url.matches("jdbc:postgresql://[^/?#]+/[a-zA-Z0-9_]+_test")) {
                throw new IllegalStateException("ADMIN_TEST_JDBC_URL must be a PostgreSQL URL for a disposable *_test database, without options");
            }
            var schema = new DisposableSchema(url, required("ADMIN_TEST_DB_USERNAME"),
                    required("ADMIN_TEST_DB_PASSWORD"), "admin_fixture_" + UUID.randomUUID().toString().replace("-", ""));
            schema.execute("CREATE SCHEMA " + schema.name());
            return schema;
        }

        // Both JPA and Liquibase get the same isolated schema, not the application's configured data source.
        @Bean(destroyMethod = "close")
        @LiquibaseDataSource
        HikariDataSource adminTestDataSource(DisposableSchema schema) {
            var datasource = new HikariDataSource();
            datasource.setJdbcUrl(schema.url());
            datasource.setUsername(schema.username());
            datasource.setPassword(schema.password());
            datasource.setSchema(schema.name());
            return datasource;
        }
    }

    private record DisposableSchema(String url, String username, String password, String name) implements AutoCloseable {
        private void execute(String sql) throws SQLException {
            try (var connection = DriverManager.getConnection(url, username, password);
                 var statement = connection.createStatement()) {
                statement.execute(sql);
            }
        }

        @Override
        public void close() throws SQLException {
            execute("DROP SCHEMA " + name + " CASCADE");
        }
    }
}
