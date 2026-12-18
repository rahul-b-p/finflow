package com.finflow.modules.foundation.service;

import com.finflow.core.exception.InvalidConfigurationException;
import org.apache.commons.codec.binary.Hex;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Locale;

/**
 * Computes an independently keyed HMAC-SHA256 blind index for canonical email addresses.
 * Retains uniqueness and exact equality without exposing plaintext or deterministic ciphertext.
 */
public final class EmailLookupKey {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final String KEY_DERIVATION_LABEL = "finflow:foundation:email-lookup-key:v1";
    private static final String DEFAULT_DEV_PII_KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    private static volatile SecretKey hmacKey;

    static {
        initFromEnvironmentOrDefault();
    }

    private EmailLookupKey() {
    }

    public static synchronized void init(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length != 32) {
            throw new InvalidConfigurationException("EMAIL_LOOKUP_KEY must be 32 bytes (256-bit HMAC key)");
        }
        hmacKey = new SecretKeySpec(keyBytes, HMAC_ALGORITHM);
    }

    public static synchronized void initDerivedFromPiiKey(byte[] piiKeyBytes) {
        if (piiKeyBytes == null || piiKeyBytes.length != 32) {
            throw new InvalidConfigurationException("PII_ENCRYPTION_KEY must be 32 bytes");
        }
        byte[] derived = hmac(new SecretKeySpec(piiKeyBytes, HMAC_ALGORITHM),
                KEY_DERIVATION_LABEL.getBytes(StandardCharsets.UTF_8));
        hmacKey = new SecretKeySpec(derived, HMAC_ALGORITHM);
    }

    public static String normalize(String email) {
        if (email == null) {
            return "";
        }
        return email.trim().toLowerCase(Locale.ROOT);
    }

    public static String hash(String email) {
        String canonical = normalize(email);
        if (canonical.isEmpty()) {
            throw new IllegalArgumentException("Email must not be blank");
        }
        SecretKey key = ensureKeyInitialized();
        return Hex.encodeHexString(hmac(key, canonical.getBytes(StandardCharsets.UTF_8)));
    }

    private static SecretKey ensureKeyInitialized() {
        SecretKey existing = hmacKey;
        if (existing != null) {
            return existing;
        }
        initFromEnvironmentOrDefault();
        return hmacKey;
    }

    private static synchronized void initFromEnvironmentOrDefault() {
        String lookupKey = readConfig("EMAIL_LOOKUP_KEY", "finflow.security.email-lookup-key");
        if (lookupKey != null && !lookupKey.isBlank()) {
            init(decode32(lookupKey, "EMAIL_LOOKUP_KEY"));
            return;
        }
        String piiKey = readConfig("PII_ENCRYPTION_KEY", "finflow.security.pii-encryption-key");
        if (piiKey == null || piiKey.isBlank()) {
            piiKey = DEFAULT_DEV_PII_KEY;
        }
        initDerivedFromPiiKey(decode32(piiKey, "PII_ENCRYPTION_KEY"));
    }

    private static String readConfig(String envName, String propertyName) {
        String value = System.getenv(envName);
        if (value == null || value.isBlank()) {
            value = System.getProperty(propertyName);
        }
        return value;
    }

    private static byte[] decode32(String base64, String name) {
        try {
            byte[] bytes = Base64.getDecoder().decode(base64.trim());
            if (bytes.length != 32) {
                throw new InvalidConfigurationException(name + " must be 32 bytes, actual: " + bytes.length);
            }
            return bytes;
        } catch (IllegalArgumentException e) {
            throw new InvalidConfigurationException(name + " is not valid Base64", e);
        }
    }

    private static byte[] hmac(SecretKey key, byte[] payload) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(key);
            return mac.doFinal(payload);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not compute email lookup index", e);
        }
    }
}
