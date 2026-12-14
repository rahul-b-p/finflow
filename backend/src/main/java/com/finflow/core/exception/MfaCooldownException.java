package com.finflow.core.exception;

import org.springframework.http.HttpStatus;

public class MfaCooldownException extends BaseException {
    private final long retryAfterSeconds;

    public MfaCooldownException(long retryAfterSeconds) {
        super("Too many incorrect MFA codes. Wait before requesting a new challenge.",
                HttpStatus.TOO_MANY_REQUESTS, "MFA_COOLDOWN");
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public long getRetryAfterSeconds() {
        return retryAfterSeconds;
    }
}
