package com.finflow.core.security;

import com.finflow.core.exception.IdDecryptionException;
import org.springframework.stereotype.Service;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;

/**
 * Service for obfuscating and de-obfuscating internal UUIDs into session-scoped opaque tokens.
 * Complies with Constitution Principle I: Zero raw database identifiers exposed over the wire.
 * Format: id_v1_<Base64Url(iv + ciphertext + authTag)>
 */
@Service
public class IdObfuscationService {

    public static final String PREFIX = "id_v1_";
    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH_BYTES = 12; // 96 bits
    private static final int TAG_LENGTH_BITS = 128; // 16 bytes
    private static final int TOKEN_BYTES = IV_LENGTH_BYTES + 36 + TAG_LENGTH_BITS / 8;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /**
     * Generates a cryptographically strong 256-bit session encryption key.
     */
    public String generateSessionKey() {
        byte[] keyBytes = new byte[32];
        SECURE_RANDOM.nextBytes(keyBytes);
        return Base64.getEncoder().encodeToString(keyBytes);
    }

    /**
     * Obfuscates a UUID into an ephemeral token using the session's AES key.
     */
    public String obfuscate(UUID id, String base64SessionKey) {
        return obfuscate(id, base64SessionKey, null);
    }

    private String obfuscate(UUID id, String base64SessionKey, byte[] scope) {
        if (id == null) {
            return null;
        }
        if (base64SessionKey == null || base64SessionKey.isBlank()) {
            throw new IdDecryptionException("Session key must not be null or blank");
        }

        try {
            SecretKey secretKey = scope == null
                    ? new SecretKeySpec(Base64.getDecoder().decode(base64SessionKey), ALGORITHM)
                    : referenceKey(base64SessionKey);

            byte[] iv = new byte[IV_LENGTH_BYTES];
            SECURE_RANDOM.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            if (scope != null) {
                cipher.updateAAD(scope);
            }

            byte[] plaintext = id.toString().getBytes(StandardCharsets.UTF_8);
            byte[] ciphertext = cipher.doFinal(plaintext);

            ByteBuffer buffer = ByteBuffer.allocate(iv.length + ciphertext.length);
            buffer.put(iv);
            buffer.put(ciphertext);

            String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(buffer.array());
            return PREFIX + encoded;
        } catch (Exception e) {
            throw new IdDecryptionException("Failed to obfuscate entity identifier", e);
        }
    }

    public String obfuscateScoped(UUID id, String base64SessionKey, String scope) {
        return obfuscate(id, base64SessionKey, scopeBytes(scope));
    }

    public UUID deobfuscateScoped(String token, String base64SessionKey, String scope) {
        byte[] aad = scopeBytes(scope);
        SecretKey key = referenceKey(base64SessionKey);

        // Fixed-size, canonical encoding bounds work on untrusted tokens and rejects alternate spellings.
        if (token == null || token.length() != PREFIX.length() + (TOKEN_BYTES * 8 + 5) / 6
                || !token.startsWith(PREFIX)) {
            throw invalidScopedToken();
        }
        try {
            String payload = token.substring(PREFIX.length());
            byte[] decoded = Base64.getUrlDecoder().decode(payload);
            if (decoded.length != TOKEN_BYTES
                    || !Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(payload)) {
                throw invalidScopedToken();
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, decoded, 0, IV_LENGTH_BYTES));
            cipher.updateAAD(aad);
            byte[] plaintext = cipher.doFinal(decoded, IV_LENGTH_BYTES, decoded.length - IV_LENGTH_BYTES);
            return UUID.fromString(new String(plaintext, StandardCharsets.UTF_8));
        } catch (AEADBadTagException | IllegalArgumentException ex) {
            throw invalidScopedToken();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Reference cryptography unavailable");
        }
    }

    public String obfuscateScopedPayload(byte[] payload, String base64SessionKey, String scope) {
        if (payload == null || payload.length == 0) {
            throw new IllegalArgumentException("Payload must not be empty");
        }
        byte[] aad = scopeBytes(scope);
        SecretKey key = referenceKey(base64SessionKey);
        try {
            byte[] iv = new byte[IV_LENGTH_BYTES];
            SECURE_RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            cipher.updateAAD(aad);
            byte[] ciphertext = cipher.doFinal(payload);
            ByteBuffer buffer = ByteBuffer.allocate(iv.length + ciphertext.length);
            buffer.put(iv);
            buffer.put(ciphertext);
            return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(buffer.array());
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Reference cryptography unavailable");
        }
    }

    public byte[] deobfuscateScopedPayload(String token, String base64SessionKey, String scope, int maxPayloadBytes) {
        byte[] aad = scopeBytes(scope);
        SecretKey key = referenceKey(base64SessionKey);
        int maxDecodedBytes = IV_LENGTH_BYTES + maxPayloadBytes + (TAG_LENGTH_BITS / 8);
        int maxTokenLength = PREFIX.length() + ((maxDecodedBytes * 8 + 5) / 6) + 2;
        if (token == null || token.length() > maxTokenLength || !token.startsWith(PREFIX)) {
            throw invalidScopedToken();
        }
        try {
            String encoded = token.substring(PREFIX.length());
            byte[] decoded = Base64.getUrlDecoder().decode(encoded);
            if (decoded.length <= IV_LENGTH_BYTES + (TAG_LENGTH_BITS / 8)
                    || decoded.length > maxDecodedBytes
                    || !Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(encoded)) {
                throw invalidScopedToken();
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, decoded, 0, IV_LENGTH_BYTES));
            cipher.updateAAD(aad);
            return cipher.doFinal(decoded, IV_LENGTH_BYTES, decoded.length - IV_LENGTH_BYTES);
        } catch (AEADBadTagException | IllegalArgumentException ex) {
            throw invalidScopedToken();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Reference cryptography unavailable");
        }
    }

    private static SecretKey referenceKey(String base64SessionKey) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64SessionKey == null ? "" : base64SessionKey);
            if (keyBytes.length == 32) return new SecretKeySpec(keyBytes, ALGORITHM);
        } catch (IllegalArgumentException ignored) {
            // Do not propagate parser messages containing session key material.
        }
        throw new IllegalStateException("Invalid session encryption state");
    }

    private static byte[] scopeBytes(String scope) {
        if (scope == null || scope.isBlank()) throw new IllegalArgumentException("A reference scope is required");
        return scope.getBytes(StandardCharsets.UTF_8);
    }

    private static IdDecryptionException invalidScopedToken() {
        return new IdDecryptionException("The reference is invalid or stale");
    }

    /**
     * De-obfuscates an opaque token back into the underlying UUID using the session key.
     * Throws IdDecryptionException (HTTP 449) if invalid, expired, or tampered.
     */
    public UUID deobfuscate(String token, String base64SessionKey) {
        if (token == null || !token.startsWith(PREFIX)) {
            throw new IdDecryptionException("Invalid identifier token prefix: expected " + PREFIX);
        }
        if (base64SessionKey == null || base64SessionKey.isBlank()) {
            throw new IdDecryptionException("Session key must not be null or blank");
        }

        try {
            String payload = token.substring(PREFIX.length());
            byte[] decoded = Base64.getUrlDecoder().decode(payload);

            if (decoded.length < IV_LENGTH_BYTES + (TAG_LENGTH_BITS / 8)) {
                throw new IdDecryptionException("Identifier token payload too short");
            }

            ByteBuffer buffer = ByteBuffer.wrap(decoded);
            byte[] iv = new byte[IV_LENGTH_BYTES];
            buffer.get(iv);

            byte[] ciphertext = new byte[buffer.remaining()];
            buffer.get(ciphertext);

            byte[] keyBytes = Base64.getDecoder().decode(base64SessionKey);
            SecretKey secretKey = new SecretKeySpec(keyBytes, ALGORITHM);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));

            byte[] plaintext = cipher.doFinal(ciphertext);
            String rawUuid = new String(plaintext, StandardCharsets.UTF_8);
            return UUID.fromString(rawUuid);
        } catch (IdDecryptionException e) {
            throw e;
        } catch (Exception e) {
            throw new IdDecryptionException("Failed to decrypt obfuscated ID token: verification failed or tampered payload", e);
        }
    }
}
