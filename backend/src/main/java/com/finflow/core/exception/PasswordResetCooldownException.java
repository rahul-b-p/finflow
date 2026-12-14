package com.finflow.core.exception;

public class PasswordResetCooldownException extends CodeCooldownException {
    public PasswordResetCooldownException(long retryAfterSeconds) {
        super("Too many incorrect password reset codes. Wait before requesting or confirming a new code.",
                "PASSWORD_RESET_COOLDOWN", retryAfterSeconds);
    }
}
