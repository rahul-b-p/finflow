package com.finflow.modules.auth.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.config.GoogleOAuth2Properties;
import com.finflow.core.exception.GoogleSignInException;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

@Component
class GoogleOidcClient {
    private static final URI TOKEN_ENDPOINT = URI.create("https://oauth2.googleapis.com/token");
    private static final URI JWKS_ENDPOINT = URI.create("https://www.googleapis.com/oauth2/v3/certs");
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final Set<String> ISSUERS = Set.of("https://accounts.google.com", "accounts.google.com");
    private final GoogleOAuth2Properties properties;
    private final ObjectMapper json;
    private final HttpClient http;
    private Map<String, PublicKey> keys = Map.of();
    private Instant keysLoadedAt = Instant.EPOCH;

    @Autowired
    GoogleOidcClient(GoogleOAuth2Properties properties, ObjectMapper json) {
        this(properties, json, HttpClient.newBuilder().connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER).build());
    }

    GoogleOidcClient(GoogleOAuth2Properties properties, ObjectMapper json, HttpClient http) {
        this.properties = properties;
        this.json = json;
        this.http = http;
    }

    Profile exchange(String code, String verifier, String nonce) {
        String form = Map.of("grant_type", "authorization_code", "code", code, "code_verifier", verifier,
                        "client_id", properties.clientId(), "client_secret", properties.clientSecret(),
                        "redirect_uri", properties.redirectUri()).entrySet().stream()
                .map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        JsonNode response = send(HttpRequest.newBuilder(TOKEN_ENDPOINT).timeout(TIMEOUT)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), true);
        String token = response.path("id_token").textValue();
        if (token == null || token.isBlank() || token.length() > 16_384) {
            throw GoogleSignInException.invalidProof();
        }
        try {
            Claims claims = Jwts.parser()
                    .keyLocator(header -> {
                        if (!(header instanceof JwsHeader jws) || !"RS256".equals(jws.getAlgorithm())
                                || jws.getKeyId() == null) {
                            throw GoogleSignInException.invalidProof();
                        }
                        return key(jws.getKeyId());
                    }).build().parseSignedClaims(token).getPayload();
            return profile(claims, nonce);
        } catch (JwtException | IllegalArgumentException ignored) {
            // The upstream response and parser exceptions can contain credentials or raw claims.
            throw GoogleSignInException.invalidProof();
        }
    }

    private Profile profile(Claims claims, String nonce) {
        Set<String> audiences = claims.getAudience();
        Object authorizedParty = claims.get("azp");
        String issuer = claims.getIssuer();
        String subject = claims.getSubject();
        if (issuer == null || !ISSUERS.contains(issuer) || audiences == null
                || !audiences.contains(properties.clientId())
                || ((audiences.size() > 1 || authorizedParty != null) && !properties.clientId().equals(authorizedParty))
                || claims.getExpiration() == null || !claims.getExpiration().toInstant().isAfter(Instant.now())
                || !nonce.equals(claims.get("nonce")) || subject == null || subject.isBlank()
                || subject.length() > 255 || !subject.chars().allMatch(c -> c >= 33 && c <= 126)) {
            throw GoogleSignInException.invalidProof();
        }
        if (!Boolean.TRUE.equals(claims.get("email_verified"))) {
            throw GoogleSignInException.unverifiedEmail();
        }
        if (!(claims.get("email") instanceof String rawEmail)) {
            throw GoogleSignInException.invalidProof();
        }
        String email = rawEmail.toLowerCase(Locale.ROOT);
        int at = email.indexOf('@');
        if (at <= 0 || at == email.length() - 1 || at != email.lastIndexOf('@')
                || email.getBytes(StandardCharsets.UTF_8).length > 254
                || email.codePoints().anyMatch(c -> Character.isWhitespace(c) || Character.isISOControl(c))) {
            throw GoogleSignInException.invalidProof();
        }
        boolean authoritative = email.endsWith("@gmail.com")
                || (claims.get("hd") instanceof String domain && !domain.isBlank());
        return new Profile(subject, email, name(claims.get("given_name"), "Google"),
                name(claims.get("family_name"), "User"), authoritative);
    }

    private static String name(Object value, String fallback) {
        // The existing 255-character columns hold Base64 of the name plus 28 bytes of AES-GCM overhead.
        return value instanceof String name && !name.isBlank() && name.getBytes(StandardCharsets.UTF_8).length <= 161
                && name.codePoints().noneMatch(Character::isISOControl) ? name.strip() : fallback;
    }

    private synchronized PublicKey key(String kid) {
        Instant now = Instant.now();
        if (now.isAfter(keysLoadedAt.plusSeconds(300))
                || (!keys.containsKey(kid) && now.isAfter(keysLoadedAt.plusSeconds(60)))) {
            JsonNode jwks = send(HttpRequest.newBuilder(JWKS_ENDPOINT).timeout(TIMEOUT).GET().build(), false);
            Map<String, PublicKey> refreshed = new HashMap<>();
            try {
                KeyFactory factory = KeyFactory.getInstance("RSA");
                for (JsonNode jwk : jwks.path("keys")) {
                    if ("RSA".equals(jwk.path("kty").asText()) && "RS256".equals(jwk.path("alg").asText())
                            && "sig".equals(jwk.path("use").asText()) && jwk.path("kid").isTextual()) {
                        BigInteger modulus = unsigned(jwk.path("n").asText());
                        BigInteger exponent = unsigned(jwk.path("e").asText());
                        refreshed.put(jwk.path("kid").asText(), factory.generatePublic(new RSAPublicKeySpec(modulus, exponent)));
                    }
                }
            } catch (GeneralSecurityException | IllegalArgumentException ignored) {
                throw GoogleSignInException.unavailable();
            }
            if (refreshed.isEmpty()) {
                throw GoogleSignInException.unavailable();
            }
            keys = Map.copyOf(refreshed);
            keysLoadedAt = Instant.now();
        }
        PublicKey key = keys.get(kid);
        if (key == null) {
            throw GoogleSignInException.invalidProof();
        }
        return key;
    }

    private static BigInteger unsigned(String value) {
        return new BigInteger(1, Base64.getUrlDecoder().decode(value));
    }

    private JsonNode send(HttpRequest request, boolean exchange) {
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (exchange && response.statusCode() == 400) {
                throw GoogleSignInException.invalidProof();
            }
            if (response.statusCode() != 200) {
                throw GoogleSignInException.unavailable();
            }
            JsonNode body = json.readTree(response.body());
            if (body == null || !body.isObject()) {
                throw GoogleSignInException.unavailable();
            }
            return body;
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
            throw GoogleSignInException.unavailable();
        } catch (IOException ignored) {
            throw GoogleSignInException.unavailable();
        }
    }

    record Profile(String subject, String email, String firstName, String lastName, boolean emailAuthoritative) {
        @Override public String toString() { return "Profile[redacted]"; }
    }
}
