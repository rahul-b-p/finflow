package com.finflow.modules.rbac;

import com.finflow.FinflowApplication;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.auth.dto.request.RegistrationRequest;
import com.finflow.modules.auth.service.AuthService;
import com.finflow.modules.auth.service.SessionService;
import com.finflow.modules.foundation.repository.UserRepository;
import com.finflow.modules.rbac.RbacTestSupport.DisposableServices;
import com.finflow.modules.rbac.RbacTestSupport.FixtureAction;
import com.finflow.modules.rbac.RbacTestSupport.FixtureAuthorization;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import com.finflow.modules.rbac.service.AccountApprovalService;
import com.finflow.modules.rbac.service.MemberRequestService;
import com.finflow.modules.rbac.service.RoleAssignmentService;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.MapPropertySource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Opt-in, test-classpath-only loopback server for local browser and layout review.
 * Never included in production builds and never executed unless {@code -Drbac.browserReview=true}.
 */
public final class RbacBrowserReviewFixture {

    private static final String TEST_PASSWORD = "RbacTestOnlyPassword123!";
    private static final String ADMIN_EMAIL = "admin@rbac.example.test";
    private static final int MAX_WINDOW_SECONDS = 1800;

    private RbacBrowserReviewFixture() {}

    public static void runFromSystemProperties() {
        int requestedSeconds = Integer.getInteger("rbac.browserReviewSeconds", 300);
        int boundedSeconds = Math.max(1, Math.min(requestedSeconds, MAX_WINDOW_SECONDS));
        int port = Integer.getInteger("rbac.browserReviewPort", 8080);
        runBounded(port, Duration.ofSeconds(boundedSeconds));
    }

    static void runBounded(int port, Duration window) {
        try (var services = DisposableServices.start()) {
            Map<String, Object> properties = Map.ofEntries(
                    Map.entry("spring.profiles.active", "rbac-test"),
                    Map.entry("spring.datasource.url", services.jdbcUrl()),
                    Map.entry("spring.datasource.username", services.username()),
                    Map.entry("spring.datasource.password", services.password()),
                    Map.entry("spring.data.redis.host", "127.0.0.1"),
                    Map.entry("spring.data.redis.port", services.redisPort()),
                    Map.entry("spring.data.redis.password", services.password()),
                    Map.entry("server.address", "127.0.0.1"),
                    Map.entry("server.port", port),
                    Map.entry("finflow.cors.allowed-origins", "http://localhost:5173")
            );
            try (ConfigurableApplicationContext context = new SpringApplicationBuilder(
                    FinflowApplication.class, FixtureAction.class, FixtureBeans.class)
                    .web(WebApplicationType.SERVLET)
                    .profiles("rbac-test")
                    .initializers((ApplicationContextInitializer<ConfigurableApplicationContext>) ctx ->
                            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("browserReview", properties)))
                    .run()) {
                seedSyntheticWorkspace(context);
                System.out.println("=== FinFlow RBAC Browser Review Fixture (loopback-only) ===");
                System.out.println("Backend URL : http://127.0.0.1:" + port);
                System.out.println("Frontend URL: http://localhost:5173 (run `npm run dev` in frontend/)");
                System.out.println("Super Admin : " + ADMIN_EMAIL + " / " + TEST_PASSWORD);
                System.out.println("Reviewer    : reviewer@rbac.example.test / " + TEST_PASSWORD);
                System.out.println("Member      : member@rbac.example.test / " + TEST_PASSWORD);
                System.out.println("Window      : " + window.toSeconds() + "s (bounded)");
                Thread.sleep(window.toMillis());
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private static void seedSyntheticWorkspace(ConfigurableApplicationContext context) {
        var jdbc = context.getBean(JdbcTemplate.class);
        var tx = context.getBean(PlatformTransactionManager.class);
        var auth = context.getBean(AuthService.class);
        var users = context.getBean(UserRepository.class);
        var approvals = context.getBean(AccountApprovalService.class);
        var roles = context.getBean(RoleAssignmentService.class);
        var requests = context.getBean(MemberRequestService.class);
        var sessions = context.getBean(SessionService.class);

        new TransactionTemplate(tx).executeWithoutResult(status -> {
            jdbc.execute("ALTER TABLE rbac_privileges DISABLE TRIGGER rbac_catalog_migration_only");
            jdbc.update("""
                    INSERT INTO rbac_privileges (code, label, default_eligible, requestable)
                    VALUES (?, ?, ?, ?) ON CONFLICT (code) DO NOTHING
                    """, RbacTestSupport.REQUESTABLE_CAPABILITY.code(),
                    RbacTestSupport.REQUESTABLE_CAPABILITY.label(),
                    RbacTestSupport.REQUESTABLE_CAPABILITY.defaultEligible(),
                    RbacTestSupport.REQUESTABLE_CAPABILITY.requestable());
            jdbc.execute("ALTER TABLE rbac_privileges ENABLE ALWAYS TRIGGER rbac_catalog_migration_only");
        });

        UUID superAdminId = users.findUserByEmail(ADMIN_EMAIL).orElseThrow().getId();
        UUID reviewerId = registerAndApprove(auth, users, approvals, sessions, superAdminId, "reviewer@rbac.example.test", "Review", "Admin");
        UUID memberId = registerAndApprove(auth, users, approvals, sessions, superAdminId, "member@rbac.example.test", "Demo", "Member");
        UUID requesterId = registerAndApprove(auth, users, approvals, sessions, superAdminId, "requester@rbac.example.test", "Queue", "Requester");

        runAs(sessions, superAdminId, ADMIN_EMAIL, () -> {
            roles.assign(reviewerId, "END_USER", "ADMIN");
            return null;
        });
        runAs(sessions, requesterId, "requester@rbac.example.test", () ->
                requests.submit(RbacTestSupport.REQUESTABLE_CAPABILITY.code(), "Needed for local browser review verification."));
        if (memberId == null) {
            throw new IllegalStateException("Expected synthetic member account");
        }
    }

    private static UUID registerAndApprove(AuthService auth, UserRepository users, AccountApprovalService approvals,
                                           SessionService sessions, UUID adminId, String email, String first, String last) {
        RegistrationRequest req = new RegistrationRequest();
        req.setEmail(email);
        req.setPassword(TEST_PASSWORD);
        req.setFirstName(first);
        req.setLastName(last);
        req.setPhone("+15550001000");
        auth.registerUser(req);
        UUID id = users.findUserByEmail(email).orElseThrow().getId();
        runAs(sessions, adminId, ADMIN_EMAIL, () -> approvals.approvePendingEndUser(id));
        return id;
    }

    private static <T> T runAs(SessionService sessions, UUID accountId, String email, java.util.function.Supplier<T> action) {
        var session = sessions.createSession(accountId, "ACTIVE", List.of("END_USER"), "127.0.0.1", "RBAC browser review fixture");
        var principal = new UserPrincipal(accountId, email, session.sessionId(), List.of("END_USER"));
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
        SecurityContextHolder.setContext(context);
        try {
            return action.get();
        } finally {
            SecurityContextHolder.clearContext();
            sessions.revokeSession(session.sessionId());
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class FixtureBeans {
        @Bean
        FixtureAuthorization rbacFixtureAuthorization(RbacPrivilegeEvaluator evaluator) {
            return new FixtureAuthorization(evaluator::allows);
        }
    }
}
