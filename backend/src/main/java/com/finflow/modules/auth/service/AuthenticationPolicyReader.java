package com.finflow.modules.auth.service;

/**
 * Auth-owned read boundary for effective session lifetime and two-factor policy.
 * Admin persistence implements this port without coupling Auth to Admin tables directly.
 */
public interface AuthenticationPolicyReader {

    enum TwoFactorPolicyMode {
        REQUIRED,
        OPTIONAL
    }

    record EffectivePolicy(
            boolean saved,
            TwoFactorPolicyMode twoFactorMode,
            Integer sessionLifetimeMinutes,
            long enforcementGeneration,
            long revision
    ) {}

    EffectivePolicy readPolicy();
}
