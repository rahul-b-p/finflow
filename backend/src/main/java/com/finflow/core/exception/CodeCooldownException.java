package com.finflow.core.exception;

import org.springframework.http.HttpStatus;

public abstract class CodeCooldownException extends BaseException {
    private final long retryAfterSeconds;

    protected CodeCooldownException(String message, String errorCode, long retryAfterSeconds) {
        super(message, HttpStatus.TOO_MANY_REQUESTS, errorCode);
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public long getRetryAfterSeconds() {
        return retryAfterSeconds;
    }
}
