package com.finflow.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.StringUtils;

import java.net.URI;
import java.util.Set;

@ConfigurationProperties("finflow.auth.google")
public record GoogleOAuth2Properties(String clientId, String clientSecret, String redirectUri) {
    private static final String CALLBACK_PATH = "/oauth2/google/callback";

    public GoogleOAuth2Properties {
        requireSetting(clientId, "GOOGLE_CLIENT_ID");
        requireSetting(clientSecret, "GOOGLE_CLIENT_SECRET");
        requireSetting(redirectUri, "GOOGLE_REDIRECT_URI");
        if (!validRedirect(redirectUri)) {
            throw new IllegalArgumentException("GOOGLE_REDIRECT_URI must point to the frontend at "
                    + CALLBACK_PATH + " using HTTPS or loopback HTTP, without a query or fragment");
        }
    }

    private static void requireSetting(String value, String envVar) {
        if (!StringUtils.hasText(value)) {
            throw new IllegalArgumentException(envVar + " must be set");
        }
    }

    private static boolean validRedirect(String redirectUri) {
        try {
            URI uri = URI.create(redirectUri);
            return uri.getHost() != null && uri.getUserInfo() == null && uri.getFragment() == null
                    && uri.getRawQuery() == null && CALLBACK_PATH.equals(uri.getRawPath())
                    && ("https".equalsIgnoreCase(uri.getScheme()) || ("http".equalsIgnoreCase(uri.getScheme())
                    && Set.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost())));
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    public boolean httpsRedirect() {
        return "https".equalsIgnoreCase(URI.create(redirectUri).getScheme());
    }

    @Override
    public String toString() { return "GoogleOAuth2Properties[redacted]"; }
}
