package com.finflow.core.exception;

public class MfaCooldownException extends CodeCooldownException {
    public MfaCooldownException(long retryAfterSeconds) {
        super("Too many incorrect MFA codes. Wait before requesting a new challenge.",
                "MFA_COOLDOWN", retryAfterSeconds);
    }
}
