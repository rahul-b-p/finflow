package com.finflow.core.exception;

import org.springframework.http.HttpStatus;

public class InvalidMfaChallengeException extends BaseException {
    public InvalidMfaChallengeException() {
        super("Invalid or expired MFA challenge", HttpStatus.UNAUTHORIZED, "INVALID_MFA_CHALLENGE");
    }
}
