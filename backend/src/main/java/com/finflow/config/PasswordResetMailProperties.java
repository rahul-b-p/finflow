package com.finflow.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.StringUtils;

@ConfigurationProperties("finflow.auth.password-reset.mail")
public record PasswordResetMailProperties(String smtpHost, Integer smtpPort, String fromAddress) {
    public int resolvedPort() {
        return smtpPort != null && smtpPort > 0 ? smtpPort : 1025;
    }

    public String resolvedFrom() {
        return StringUtils.hasText(fromAddress) ? fromAddress.trim() : "no-reply@finflow.internal";
    }

    public boolean smtpConfigured() {
        return StringUtils.hasText(smtpHost);
    }
}
