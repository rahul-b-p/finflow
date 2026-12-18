package com.finflow.core.exception;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.finflow.core.exception.RbacProblemException.Code;
import com.finflow.modules.admin.web.AdminProblemException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.core.MethodParameter;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.method.annotation.ExceptionHandlerMethodResolver;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import org.springframework.http.HttpMethod;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class GlobalExceptionHandlerTest {

    private GlobalExceptionHandler exceptionHandler;

    @BeforeEach
    void setUp() {
        exceptionHandler = new GlobalExceptionHandler();
        MDC.clear();
    }

    @Test
    @DisplayName("Handles ResourceNotFoundException with 404 RFC 7807 problem detail")
    void shouldHandleResourceNotFoundException() {
        MDC.put("correlationId", "corr-test-123");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users/non-existent");

        ResourceNotFoundException ex = new ResourceNotFoundException("User", "admin@finflow.internal");
        ResponseEntity<ProblemDetailResponse> response = exceptionHandler.handleBaseException(ex, request);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getStatus()).isEqualTo(404);
        assertThat(response.getBody().getCode()).isEqualTo("RESOURCE_NOT_FOUND");
        assertThat(response.getBody().getCorrelationId()).isEqualTo("corr-test-123");
        assertThat(response.getBody().getInstance()).isEqualTo("/api/v1/users/non-existent");
    }

    @Test
    void rbacValidationDoesNotSerializeRejectedValuesOrInterpolatedMessages() throws Exception {
        var request = new MockHttpServletRequest("PUT", "/api/v1/rbac/requests/id_v1_reference/decision");
        var binding = new BeanPropertyBindingResult(new Object(), "body");
        binding.addError(new FieldError("body", "reason", "private reason by user@example.test", false,
                null, null, "private reason by user@example.test is not valid"));
        var method = GlobalExceptionHandler.class.getMethod("handleValidationException",
                MethodArgumentNotValidException.class, jakarta.servlet.http.HttpServletRequest.class);
        var ex = new MethodArgumentNotValidException(new MethodParameter(method, 0), binding);
        var response = exceptionHandler.handleValidationException(ex, request);
        var mapper = Jackson2ObjectMapperBuilder.json().build();
        var json = mapper.valueToTree(response.getBody());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.APPLICATION_PROBLEM_JSON);
        assertThat(json.path("instance").asText()).isEqualTo("/api/v1/rbac/requests/{requestRef}/decision");
        assertThat(json.path("errors").get(0).toString()).isEqualTo("{\"field\":\"reason\",\"message\":\"Invalid value\"}");
        assertThat(json.toString()).doesNotContain("id_v1_reference", "private reason", "user@example.test", "rejectedValue");
        assertThat(json.path("errorCode").asText()).isEqualTo("VALIDATION_FAILED");
        assertThat(json.has("code")).isFalse();
        assertThat(json.path("timestamp").isTextual()).isTrue();

        var auth = exceptionHandler.handleValidationException(ex, new MockHttpServletRequest("POST", "/api/v1/auth/login"));
        assertThat(auth.getBody().getErrors().get(0).getRejectedValue()).isEqualTo("private reason by user@example.test");
        assertThat(mapper.valueToTree(auth.getBody()).path("code").asText()).isEqualTo("VALIDATION_FAILED");
    }

    @Test
    void mapsContractConflictsAndDecodeErrorToTypedProblems() {
        var request = new MockHttpServletRequest("PUT", "/api/v1/rbac/role-targets/not-a-token/role");
        for (Code code : List.of(Code.REQUEST_ALREADY_PENDING, Code.PRIVILEGE_ALREADY_GRANTED,
                Code.REQUEST_NO_LONGER_ELIGIBLE, Code.RBAC_POLICY_CHANGED, Code.RBAC_ROLE_CHANGED, Code.LAST_ACTIVE_SUPER_ADMIN)) {
            var response = exceptionHandler.handleRbacProblem(new RbacProblemException(code), request);
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
            assertThat(response.getBody().getCode()).isEqualTo(code.name());
            assertThat(response.getBody().getInstance()).isEqualTo("/api/v1/rbac/role-targets/{accountRef}/role");
        }
        var stale = exceptionHandler.handleRbacProblem(new RbacProblemException(Code.ID_DECRYPTION_FAILED), request);
        assertThat(stale.getStatusCode().value()).isEqualTo(449);
        assertThat(stale.getBody().getCode()).isEqualTo("ID_DECRYPTION_FAILED");
    }

    @Test
    void unavailableAndUnexpectedRbacErrorsDoNotLogExceptionDetails() {
        var request = new MockHttpServletRequest("GET", "/api/v1/rbac/requests/id_v1_reference");
        Logger logger = (Logger) LoggerFactory.getLogger(GlobalExceptionHandler.class);
        var appender = new ListAppender<ILoggingEvent>();
        appender.start();
        logger.addAppender(appender);
        try {
            var unavailable = exceptionHandler.handleGeneralException(new DataAccessResourceFailureException(
                    "database error with private reason and user@example.test"), request);
            assertThat(unavailable.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
            assertThat(unavailable.getBody().getCode()).isEqualTo("RBAC_UNAVAILABLE");
            assertThat(unavailable.getHeaders().getCacheControl()).isEqualTo("no-store");
            var internal = exceptionHandler.handleGeneralException(new IllegalStateException("private reason"), request);
            assertThat(internal.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
            assertThat(appender.list).hasSize(2).allSatisfy(event -> {
                assertThat(event.getFormattedMessage()).contains("/requests/{requestRef}")
                        .doesNotContain("id_v1_reference", "private reason", "user@example.test");
                assertThat(event.getThrowableProxy()).isNull();
            });
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void adminCodesUseTheProtectedProblemContract() throws Exception {
        var mapper = Jackson2ObjectMapperBuilder.json().build();
        var codes = Map.of(400, AdminProblemException.Code.VALIDATION_FAILED,
                401, AdminProblemException.Code.INVALID_CREDENTIALS, 403, AdminProblemException.Code.ACCESS_DENIED,
                404, AdminProblemException.Code.RESOURCE_NOT_FOUND, 409, AdminProblemException.Code.STALE_REVISION,
                449, AdminProblemException.Code.ID_DECRYPTION_FAILED, 503, AdminProblemException.Code.ADMIN_UNAVAILABLE);
        var resolver = new ExceptionHandlerMethodResolver(GlobalExceptionHandler.class);
        for (var entry : codes.entrySet()) {
            var ex = new AdminProblemException(entry.getValue());
            assertThat(resolver.resolveMethod(ex)).isEqualTo(
                    GlobalExceptionHandler.class.getMethod("handleAdminProblem", AdminProblemException.class));
            var response = exceptionHandler.handleAdminProblem(ex);
            var json = mapper.valueToTree(response.getBody());
            assertThat(response.getStatusCode().value()).isEqualTo(entry.getKey());
            assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.APPLICATION_PROBLEM_JSON);
            assertThat(response.getHeaders().getCacheControl()).isEqualTo("no-store");
            assertThat(json.path("instance").asText()).isEqualTo("/api/v1/admin");
            assertThat(json.path("errorCode").asText()).isEqualTo(entry.getValue().name());
            assertThat(json.has("code")).isFalse();
            assertThat(json.path("timestamp").isTextual()).isTrue();
        }
    }

    @Test
    void adminFallbacksDoNotExposeRequestOrExceptionData() throws Exception {
        var request = new MockHttpServletRequest("POST", "/finflow/api/v1/admin/accounts/id_v1_reference");
        request.setContextPath("/finflow");
        request.setQueryString("search=person@example.test");
        var binding = new BeanPropertyBindingResult(new Object(), "body");
        binding.addError(new FieldError("body", "search", "person@example.test", false,
                null, null, "private diagnostic"));
        var method = GlobalExceptionHandler.class.getMethod("handleValidationException",
                MethodArgumentNotValidException.class, jakarta.servlet.http.HttpServletRequest.class);
        var logger = (Logger) LoggerFactory.getLogger(GlobalExceptionHandler.class);
        var appender = new ListAppender<ILoggingEvent>();
        appender.start();
        logger.addAppender(appender);
        try {
            var responses = List.of(
                    exceptionHandler.handleValidationException(
                            new MethodArgumentNotValidException(new MethodParameter(method, 0), binding), request),
                    exceptionHandler.handleBaseException(new ResourceNotFoundException("User", "person@example.test"), request),
                    exceptionHandler.handleNoResourceFound(new NoResourceFoundException(HttpMethod.POST, "id_v1_reference"), request),
                    exceptionHandler.handleGeneralException(new DataAccessResourceFailureException("private diagnostic"), request),
                    exceptionHandler.handleGeneralException(new IllegalStateException("private diagnostic"), request));
            assertThat(responses).extracting(response -> response.getStatusCode().value())
                    .containsExactly(400, 404, 404, 503, 500);
            var mapper = Jackson2ObjectMapperBuilder.json().build();
            assertThat(responses).allSatisfy(response -> {
                var json = mapper.valueToTree(response.getBody());
                assertThat(json.path("instance").asText()).isEqualTo("/api/v1/admin");
                assertThat(json.toString()).doesNotContain("id_v1_reference", "person@example.test", "private diagnostic");
                assertThat(response.getHeaders().getCacheControl()).isEqualTo("no-store");
            });
            assertThat(appender.list).hasSize(2).allSatisfy(event -> {
                assertThat(event.getFormattedMessage()).contains("/api/v1/admin")
                        .doesNotContain("id_v1_reference", "person@example.test", "private diagnostic");
                assertThat(event.getThrowableProxy()).isNull();
            });
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    @DisplayName("Handles generic Exception with 500 RFC 7807 problem detail")
    void shouldHandleGenericException() {
        MDC.put("correlationId", "corr-test-500");
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/users");

        RuntimeException ex = new RuntimeException("Unexpected fatal failure");
        ResponseEntity<ProblemDetailResponse> response = exceptionHandler.handleGeneralException(ex, request);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getStatus()).isEqualTo(500);
        assertThat(response.getBody().getCode()).isEqualTo("INTERNAL_SERVER_ERROR");
        assertThat(response.getBody().getCorrelationId()).isEqualTo("corr-test-500");
    }
}
