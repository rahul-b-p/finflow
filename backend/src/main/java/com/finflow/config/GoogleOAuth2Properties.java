package com.finflow.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.StringUtils;

import java.net.URI;
import java.util.Set;

@ConfigurationProperties("finflow.auth.google")
public record GoogleOAuth2Properties(boolean enabled, String clientId, String clientSecret, String redirectUri) {
    public boolean available() {
        if (!enabled || !StringUtils.hasText(clientId) || !StringUtils.hasText(clientSecret)
                || !StringUtils.hasText(redirectUri)) {
            return false;
        }
        try {
            URI uri = URI.create(redirectUri);
            return uri.getHost() != null && uri.getUserInfo() == null && uri.getFragment() == null
                    && ("https".equalsIgnoreCase(uri.getScheme()) || ("http".equalsIgnoreCase(uri.getScheme())
                    && Set.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost())));
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    public boolean httpsRedirect() {
        return available() && "https".equalsIgnoreCase(URI.create(redirectUri).getScheme());
    }

    @Override
    public String toString() { return "GoogleOAuth2Properties[redacted]"; }
}
