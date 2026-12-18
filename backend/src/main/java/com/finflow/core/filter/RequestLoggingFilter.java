package com.finflow.core.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UrlPathHelper;

import java.io.IOException;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class RequestLoggingFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(RequestLoggingFilter.class);
    private static final String RBAC_PATH = "/api/v1/rbac";
    public static final String ADMIN_PATH = "/api/v1/admin";

    /** A safe label even for unmatched Admin routes and malformed path references. */
    public static String adminPath(HttpServletRequest request) {
        String path = UrlPathHelper.defaultInstance.getPathWithinApplication(request);
        return path.equals(ADMIN_PATH) || path.startsWith(ADMIN_PATH + "/") ? ADMIN_PATH : null;
    }

    /** Returns a static route label for RBAC paths, including malformed references and unmatched routes. */
    public static String rbacPath(HttpServletRequest request) {
        String path = UrlPathHelper.defaultInstance.getPathWithinApplication(request);
        if (!path.equals(RBAC_PATH) && !path.startsWith(RBAC_PATH + "/")) return null;
        String route = path.substring(RBAC_PATH.length());
        return RBAC_PATH + switch (route) {
            case "/me/access", "/me/features", "/me/requests", "/requests", "/roles", "/defaults", "/role-targets" -> route;
            default -> {
                if (route.matches("/requests/[^/]+/decision")) yield "/requests/{requestRef}/decision";
                if (route.matches("/requests/[^/]+")) yield "/requests/{requestRef}";
                if (route.matches("/role-targets/[^/]+/role")) yield "/role-targets/{accountRef}/role";
                yield "";
            }
        };
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        long startTime = System.currentTimeMillis();
        String method = request.getMethod();
        String protectedRoute = adminPath(request);
        if (protectedRoute == null) protectedRoute = rbacPath(request);
        String uri = protectedRoute != null ? protectedRoute : request.getRequestURI();

        try {
            filterChain.doFilter(request, response);
        } finally {
            long duration = System.currentTimeMillis() - startTime;
            int status = response.getStatus();
            log.info("HTTP {} {} completed with status {} in {}ms", method, uri, status, duration);
        }
    }
}
