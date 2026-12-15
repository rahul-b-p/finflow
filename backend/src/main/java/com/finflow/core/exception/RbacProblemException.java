package com.finflow.core.exception;

import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;

/** A contract outcome whose detail is safe to expose without inspecting the request. */
public final class RbacProblemException extends BaseException {

    public enum Code {
        VALIDATION_FAILED(HttpStatus.BAD_REQUEST, "One or more request inputs are invalid"),
        INVALID_CREDENTIALS(HttpStatus.UNAUTHORIZED, "An active session is required"),
        ACCESS_DENIED(HttpStatus.FORBIDDEN, "Insufficient privileges"),
        RESOURCE_NOT_FOUND(HttpStatus.NOT_FOUND, "Resource not found"),
        REQUEST_ALREADY_PENDING(HttpStatus.CONFLICT, "A request is already pending"),
        PRIVILEGE_ALREADY_GRANTED(HttpStatus.CONFLICT, "The requested privilege is already granted"),
        REQUEST_NO_LONGER_ELIGIBLE(HttpStatus.CONFLICT, "The request is no longer eligible"),
        RBAC_POLICY_CHANGED(HttpStatus.CONFLICT, "The default policy has changed"),
        RBAC_ROLE_CHANGED(HttpStatus.CONFLICT, "The account role has changed"),
        LAST_ACTIVE_SUPER_ADMIN(HttpStatus.CONFLICT, "The last active Super Admin cannot be removed"),
        ID_DECRYPTION_FAILED(HttpStatusCode.valueOf(449), "The reference is invalid or stale"),
        RBAC_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE, "Access control is temporarily unavailable"),
        INTERNAL_SERVER_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, "An unexpected error occurred");

        private final HttpStatusCode status;
        private final String detail;

        Code(HttpStatusCode status, String detail) {
            this.status = status;
            this.detail = detail;
        }

        public HttpStatusCode status() {
            return status;
        }
    }

    private final Code code;

    public RbacProblemException(Code code) {
        super(code.detail, code.status(), code.name());
        this.code = code;
    }

    public Code getCode() {
        return code;
    }
}
