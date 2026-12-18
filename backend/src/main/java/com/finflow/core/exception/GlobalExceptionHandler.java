package com.finflow.core.exception;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.finflow.core.exception.RbacProblemException.Code;
import com.finflow.core.filter.CorrelationIdFilter;
import com.finflow.core.filter.RequestLoggingFilter;
import com.finflow.modules.admin.web.AdminProblemException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.dao.DataAccessException;
import org.springframework.transaction.TransactionException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    private static final Set<String> CREDENTIAL_FIELDS = Set.of(
            "password", "newPassword", "otp", "code", "mfaToken", "enrollmentToken", "refreshToken", "state");

    @ExceptionHandler(AdminProblemException.class)
    public ResponseEntity<ProblemDetailResponse> handleAdminProblem(AdminProblemException ex) {
        return protectedProblem(ex, RequestLoggingFilter.ADMIN_PATH, null);
    }

    @ExceptionHandler(RbacProblemException.class)
    public ResponseEntity<ProblemDetailResponse> handleRbacProblem(RbacProblemException ex, HttpServletRequest request) {
        if (RequestLoggingFilter.adminPath(request) != null) {
            return handleBaseException(ex, request);
        }
        String path = RequestLoggingFilter.rbacPath(request);
        if (path == null && request.getRequestURI().startsWith("/api/v1/auth/")) {
            return handleBaseException(ex, request);
        }
        return rbacProblem(ex, path, null);
    }

    @ExceptionHandler(BaseException.class)
    public ResponseEntity<ProblemDetailResponse> handleBaseException(BaseException ex, HttpServletRequest request) {
        if (RequestLoggingFilter.adminPath(request) != null) {
            var code = switch (ex.getStatus().value()) {
                case 400 -> AdminProblemException.Code.VALIDATION_FAILED;
                case 401 -> AdminProblemException.Code.INVALID_CREDENTIALS;
                case 403 -> AdminProblemException.Code.ACCESS_DENIED;
                case 404 -> AdminProblemException.Code.RESOURCE_NOT_FOUND;
                case 409 -> AdminProblemException.Code.CONFLICT;
                case 503 -> AdminProblemException.Code.ADMIN_UNAVAILABLE;
                default -> AdminProblemException.Code.INTERNAL_SERVER_ERROR;
            };
            return handleAdminProblem(new AdminProblemException(code));
        }
        String rbacPath = RequestLoggingFilter.rbacPath(request);
        if (rbacPath != null) {
            Code code;
            try {
                code = Code.valueOf(ex.getErrorCode());
            } catch (IllegalArgumentException ignored) {
                code = switch (ex.getStatus().value()) {
                    case 400 -> Code.VALIDATION_FAILED;
                    case 401 -> Code.INVALID_CREDENTIALS;
                    case 403 -> Code.ACCESS_DENIED;
                    case 404 -> Code.RESOURCE_NOT_FOUND;
                    case 449 -> Code.ID_DECRYPTION_FAILED;
                    case 503 -> Code.RBAC_UNAVAILABLE;
                    default -> Code.INTERNAL_SERVER_ERROR;
                };
            }
            return rbacProblem(new RbacProblemException(code), rbacPath, null);
        }
        log.warn("Handled business exception [{}]: {}", ex.getErrorCode(), ex.getMessage());
        String title = ex.getStatus() instanceof HttpStatus httpStatus
                ? httpStatus.getReasonPhrase()
                : (ex.getStatus().value() == 449 ? "Retry With" : "Error");

        ProblemDetailResponse response = ProblemDetailResponse.builder()
                .type("https://finflow.internal/errors/" + ex.getErrorCode().toLowerCase().replace("_", "-"))
                .title(title)
                .status(ex.getStatus().value())
                .detail(ex.getMessage())
                .code(ex.getErrorCode())
                .instance(request.getRequestURI())
                .correlationId(resolveCorrelationId())
                .timestamp(Instant.now())
                .build();

        var result = ResponseEntity.status(ex.getStatus());
        String uri = request.getRequestURI();
        if (uri != null && uri.startsWith("/api/v1/auth/mfa/")) {
            result.cacheControl(CacheControl.noStore());
            if (uri.startsWith("/api/v1/auth/mfa/enrollment") || uri.equals("/api/v1/auth/mfa/disable")) {
                result.contentType(MediaType.APPLICATION_PROBLEM_JSON);
            }
        }
        if (ex instanceof CodeCooldownException cooldown) {
            result.header(HttpHeaders.RETRY_AFTER, Long.toString(cooldown.getRetryAfterSeconds()))
                    .contentType(MediaType.APPLICATION_PROBLEM_JSON);
        }
        return result.body(response);
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ProblemDetailResponse> handleAccessDenied(AccessDeniedException ex, HttpServletRequest request) {
        Object pattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        if (Set.of("/api/v1/auth/mfa/verify",
                "/api/v1/auth/mfa/enrollment/setup",
                "/api/v1/auth/mfa/enrollment/confirm").contains(pattern)) {
            return handleBaseException(new InvalidMfaChallengeException(), request);
        }
        return handleBaseException(new BaseException("Insufficient privileges", HttpStatus.FORBIDDEN, "ACCESS_DENIED") {}, request);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ProblemDetailResponse> handleValidationException(MethodArgumentNotValidException ex, HttpServletRequest request) {
        if (RequestLoggingFilter.adminPath(request) != null) {
            return handleAdminProblem(new AdminProblemException(AdminProblemException.Code.VALIDATION_FAILED));
        }
        String rbacPath = RequestLoggingFilter.rbacPath(request);
        if (rbacPath != null) {
            List<ProblemDetailResponse.ValidationErrorItem> errors = ex.getBindingResult().getFieldErrors().stream()
                    .<ProblemDetailResponse.ValidationErrorItem>map(fe -> new RbacValidationError(fe.getField()))
                    .toList();
            return rbacProblem(new RbacProblemException(Code.VALIDATION_FAILED), rbacPath, errors);
        }
        List<ProblemDetailResponse.ValidationErrorItem> errorList = new ArrayList<>();
        for (FieldError fe : ex.getBindingResult().getFieldErrors()) {
            errorList.add(new ProblemDetailResponse.ValidationErrorItem(
                    fe.getField(),
                    CREDENTIAL_FIELDS.contains(fe.getField()) ? null : fe.getRejectedValue(),
                    fe.getDefaultMessage()
            ));
        }

        ProblemDetailResponse response = ProblemDetailResponse.builder()
                .type("https://finflow.internal/errors/validation-error")
                .title("Bad Request")
                .status(HttpStatus.BAD_REQUEST.value())
                .detail("One or more validation constraints failed on the request body")
                .code("VALIDATION_FAILED")
                .instance(request.getRequestURI())
                .correlationId(resolveCorrelationId())
                .timestamp(Instant.now())
                .errors(errorList)
                .build();

        return ResponseEntity.badRequest().body(response);
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<ProblemDetailResponse> handleNoResourceFound(NoResourceFoundException ex, HttpServletRequest request) {
        if (RequestLoggingFilter.adminPath(request) != null) {
            return handleAdminProblem(new AdminProblemException(AdminProblemException.Code.RESOURCE_NOT_FOUND));
        }
        String rbacPath = RequestLoggingFilter.rbacPath(request);
        if (rbacPath != null) {
            return rbacProblem(new RbacProblemException(Code.RESOURCE_NOT_FOUND), rbacPath, null);
        }
        ProblemDetailResponse response = ProblemDetailResponse.builder()
                .type("https://finflow.internal/errors/not-found")
                .title("Not Found")
                .status(HttpStatus.NOT_FOUND.value())
                .detail(ex.getMessage())
                .code("ENDPOINT_NOT_FOUND")
                .instance(request.getRequestURI())
                .correlationId(resolveCorrelationId())
                .timestamp(Instant.now())
                .build();

        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(response);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetailResponse> handleGeneralException(Exception ex, HttpServletRequest request) {
        boolean invalidInput = ex instanceof MethodArgumentTypeMismatchException
                || ex instanceof MissingServletRequestParameterException || ex instanceof HttpMessageNotReadableException
                || ex instanceof ConstraintViolationException
                || (ex instanceof HandlerMethodValidationException validation && !validation.isForReturnValue());
        boolean unavailable = ex instanceof DataAccessException || ex instanceof TransactionException;
        if (RequestLoggingFilter.adminPath(request) != null) {
            var code = invalidInput ? AdminProblemException.Code.VALIDATION_FAILED
                    : unavailable ? AdminProblemException.Code.ADMIN_UNAVAILABLE : AdminProblemException.Code.INTERNAL_SERVER_ERROR;
            return handleAdminProblem(new AdminProblemException(code));
        }
        String rbacPath = RequestLoggingFilter.rbacPath(request);
        if (rbacPath != null) {
            String field = null;
            if (ex instanceof MethodArgumentTypeMismatchException mismatch) {
                field = mismatch.getName();
            } else if (ex instanceof MissingServletRequestParameterException missing) {
                field = missing.getParameterName();
            } else if (ex instanceof HttpMessageNotReadableException) {
                field = "body";
            } else if (invalidInput) {
                field = "request";
            }
            if (field != null) {
                return rbacProblem(new RbacProblemException(Code.VALIDATION_FAILED), rbacPath,
                        List.of(new RbacValidationError(field)));
            }
            Code code = unavailable ? Code.RBAC_UNAVAILABLE : Code.INTERNAL_SERVER_ERROR;
            return rbacProblem(new RbacProblemException(code), rbacPath, null);
        }
        if (ex instanceof HttpMessageNotReadableException
                && "/api/v1/auth/oauth2/google/callback".equals(request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE))) {
            return handleBaseException(GoogleSignInException.invalidAttempt(), request);
        }
        log.error("Unhandled unexpected internal server exception on {}", request.getRequestURI(), ex);
        ProblemDetailResponse response = ProblemDetailResponse.builder()
                .type("https://finflow.internal/errors/internal-server-error")
                .title("Internal Server Error")
                .status(HttpStatus.INTERNAL_SERVER_ERROR.value())
                .detail("An unexpected error occurred. Please reference the correlation ID when reporting this issue.")
                .code("INTERNAL_SERVER_ERROR")
                .instance(request.getRequestURI())
                .correlationId(resolveCorrelationId())
                .timestamp(Instant.now())
                .build();

        return ResponseEntity.internalServerError().body(response);
    }

    private ResponseEntity<ProblemDetailResponse> rbacProblem(RbacProblemException ex, String path,
                                                             List<ProblemDetailResponse.ValidationErrorItem> errors) {
        if (ex.getStatus().is5xxServerError()) {
            log.error("RBAC request failed [{}] on {}", ex.getErrorCode(), path);
        }
        return protectedProblem(ex, path, errors);
    }

    private ResponseEntity<ProblemDetailResponse> protectedProblem(BaseException ex, String path,
                                                                  List<ProblemDetailResponse.ValidationErrorItem> errors) {
        var status = ex.getStatus();
        String code = ex.getErrorCode();
        if (ex instanceof AdminProblemException && status.is5xxServerError()) {
            log.error("Admin request failed [{}] on {}", code, path);
        }
        String title = status instanceof HttpStatus httpStatus ? httpStatus.getReasonPhrase() : "Retry With";
        var response = new ProtectedProblemDetailResponse();
        response.setType("https://finflow.internal/errors/" + code.toLowerCase(Locale.ROOT).replace('_', '-'));
        response.setTitle(title);
        response.setStatus(status.value());
        response.setDetail(ex.getMessage());
        response.setCode(code);
        response.setInstance(path);
        response.setCorrelationId(resolveCorrelationId());
        response.setErrors(errors);
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .header(HttpHeaders.CACHE_CONTROL, "no-store").body(response);
    }

    private static final class ProtectedProblemDetailResponse extends ProblemDetailResponse {
        @Override
        @JsonProperty("errorCode")
        public String getCode() {
            return super.getCode();
        }

        @Override
        @JsonFormat(shape = JsonFormat.Shape.STRING)
        public Instant getTimestamp() {
            return super.getTimestamp();
        }
    }

    private static final class RbacValidationError extends ProblemDetailResponse.ValidationErrorItem {
        private RbacValidationError(String field) {
            super(field, null, "Invalid value");
        }

        @Override
        @JsonIgnore
        public Object getRejectedValue() {
            return null;
        }
    }

    private String resolveCorrelationId() {
        String correlationId = MDC.get(CorrelationIdFilter.MDC_CORRELATION_ID_KEY);
        if (correlationId == null || correlationId.isBlank()) {
            return UUID.randomUUID().toString();
        }
        return correlationId;
    }
}
