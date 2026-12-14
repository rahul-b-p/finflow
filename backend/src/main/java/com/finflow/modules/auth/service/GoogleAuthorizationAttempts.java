package com.finflow.modules.auth.service;

import com.finflow.core.exception.GoogleSignInException;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.regex.Pattern;

@Component
class GoogleAuthorizationAttempts {
    static final Duration TTL = Duration.ofMinutes(5);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]{43}");
    private final StringRedisTemplate redis;

    GoogleAuthorizationAttempts(StringRedisTemplate redis) {
        this.redis = redis;
    }

    Attempt start() {
        String state = randomToken();
        String browser = randomToken();
        String verifier = randomToken();
        String nonce = randomToken();
        try {
            redis.opsForValue().set(key(state, browser), verifier + "." + nonce, TTL);
        } catch (DataAccessException ignored) {
            throw GoogleSignInException.unavailable();
        }
        return new Attempt(state, browser, encode(digest(verifier)), nonce);
    }

    Proof consume(String state, String browser) {
        if (state == null || browser == null || !TOKEN.matcher(state).matches() || !TOKEN.matcher(browser).matches()) {
            throw GoogleSignInException.invalidAttempt();
        }
        String value;
        try {
            // Both credentials select the key. Redis GETDEL checks existence and consumes it atomically.
            value = redis.opsForValue().getAndDelete(key(state, browser));
        } catch (DataAccessException ignored) {
            throw GoogleSignInException.unavailable();
        }
        if (value == null) {
            throw GoogleSignInException.invalidAttempt();
        }
        String[] parts = value.split("\\.", -1);
        if (parts.length != 2 || !TOKEN.matcher(parts[0]).matches() || !TOKEN.matcher(parts[1]).matches()) {
            throw GoogleSignInException.invalidAttempt();
        }
        return new Proof(parts[0], parts[1]);
    }

    private static String key(String state, String browser) {
        return "auth:google:attempt:" + encode(digest(state + "." + browser));
    }

    static String randomToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return encode(bytes);
    }

    static byte[] digest(String input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    record Attempt(String state, String browser, String challenge, String nonce) {
        @Override public String toString() { return "Attempt[redacted]"; }
    }

    record Proof(String verifier, String nonce) {
        @Override public String toString() { return "Proof[redacted]"; }
    }
}
