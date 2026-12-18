package com.finflow.modules.admin.web;

import com.finflow.core.exception.BaseException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;

/** Admin contract outcomes with fixed, request-independent details and no attached cause. */
public final class AdminProblemException extends BaseException {

    public enum Code {
        VALIDATION_FAILED(HttpStatus.BAD_REQUEST, "One or more request inputs are invalid"),
        INVALID_CREDENTIALS(HttpStatus.UNAUTHORIZED, "An active session is required"),
        ACCESS_DENIED(HttpStatus.FORBIDDEN, "Insufficient privileges"),
        RESOURCE_NOT_FOUND(HttpStatus.NOT_FOUND, "Resource not found"),
        STALE_REVISION(HttpStatus.CONFLICT, "The resource revision has changed"),
        CONFLICT(HttpStatus.CONFLICT, "The operation conflicts with the current state"),
        ID_DECRYPTION_FAILED(HttpStatusCode.valueOf(449), "The reference is invalid or stale"),
        ADMIN_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE, "Administration is temporarily unavailable"),
        INTERNAL_SERVER_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, "An unexpected error occurred");

        private final HttpStatusCode status;
        private final String detail;

        Code(HttpStatusCode status, String detail) {
            this.status = status;
            this.detail = detail;
        }
    }

    private final Code code;

    public AdminProblemException(Code code) {
        super(code.detail, code.status, code.name());
        this.code = code;
    }

    public Code getCode() {
        return code;
    }
}
