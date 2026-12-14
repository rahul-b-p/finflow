package com.finflow.modules.auth.service;

import java.time.Duration;

/**
 * Outbound notification port for delivering self-service password reset codes.
 */
public interface PasswordResetEmailPort {

    void sendPasswordResetOtp(String recipientEmail, String otp, Duration expiresIn);
}
