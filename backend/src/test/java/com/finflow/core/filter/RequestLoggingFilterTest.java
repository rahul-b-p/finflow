package com.finflow.core.filter;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

class RequestLoggingFilterTest {

    @Test
    void redactsValidOrMalformedReferencesWithoutRequiringAMatchedHandler() throws Exception {
        Logger logger = (Logger) LoggerFactory.getLogger(RequestLoggingFilter.class);
        var appender = new ListAppender<ILoggingEvent>();
        appender.start();
        logger.addAppender(appender);
        try {
            var filter = new RequestLoggingFilter();
            for (String path : new String[]{"/requests/id_v1_ref/decision", "/role-targets/person%40example.test/role",
                    "/requests/id_v1_ref/unknown", "/%72equests/id_v1_ref"}) {
                var request = new MockHttpServletRequest("PUT", "/finflow/api/v1/rbac" + path);
                request.setContextPath("/finflow");
                filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
            }
            assertThat(appender.list).extracting(ILoggingEvent::getFormattedMessage).satisfiesExactly(
                    message -> assertThat(message).contains("/requests/{requestRef}/decision").doesNotContain("id_v1_ref"),
                    message -> assertThat(message).contains("/role-targets/{accountRef}/role").doesNotContain("person"),
                    message -> assertThat(message).contains("/api/v1/rbac completed").doesNotContain("id_v1_ref"),
                    message -> assertThat(message).contains("/requests/{requestRef}").doesNotContain("id_v1_ref"));
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void adminRequestsLogOnlyTheNamespaceEvenWhenNoRouteMatches() throws Exception {
        var logger = (Logger) LoggerFactory.getLogger(RequestLoggingFilter.class);
        var appender = new ListAppender<ILoggingEvent>();
        appender.start();
        logger.addAppender(appender);
        try {
            var request = new MockHttpServletRequest("GET", "/finflow/api/v1/%61dmin/audit/revisions/id_v1_ref");
            request.setContextPath("/finflow");
            request.setQueryString("search=person@example.test");
            new RequestLoggingFilter().doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
            assertThat(appender.list).singleElement().satisfies(event ->
                    assertThat(event.getFormattedMessage()).contains("/api/v1/admin completed")
                            .doesNotContain("id_v1_ref", "person@example.test"));
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    @DisplayName("Executes request logging without error")
    void shouldLogRequestExecution() throws ServletException, IOException {
        RequestLoggingFilter filter = new RequestLoggingFilter();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/actuator/health");
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain filterChain = new MockFilterChain();

        assertThatCode(() -> filter.doFilter(request, response, filterChain))
                .doesNotThrowAnyException();
    }
}
