package com.finflow.core.audit;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.UUID;

@Component
public class AuditAttribution {

    private static final String HMAC = "HmacSHA256";
    private final SecretKeySpec actorKey;

    public AuditAttribution(@Value("${finflow.security.pii-encryption-key}") String encryptionKey) {
        try {
            byte[] key = Base64.getDecoder().decode(encryptionKey.trim());
            if (key.length != 32) {
                throw new IllegalArgumentException();
            }
            actorKey = new SecretKeySpec(mac(new SecretKeySpec(key, HMAC), "finflow:audit-actor:v1"), HMAC);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Invalid audit attribution configuration");
        }
    }

    public String protectedActor(UUID actor) {
        if (actor == null) {
            return "UNAVAILABLE"; // Existing shadow columns require a non-null actor.
        }
        return "v1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(mac(actorKey, actor.toString()));
    }

    public String maskedRemoteAddress() {
        if (!(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes request)) {
            return null;
        }
        // Only the servlet peer (or a container-configured trusted proxy boundary) is authoritative.
        String remote = request.getRequest().getRemoteAddr();
        if (remote == null || remote.length() > 45) {
            return null;
        }
        if (!remote.contains(":")) {
            return remote.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}") ? maskIpv4(remote) : null;
        }
        if (!remote.matches("[0-9a-fA-F:.]+")) {
            return null;
        }
        try {
            byte[] address = InetAddress.getByName(remote).getAddress(); // Colon and literal-only alphabet: no DNS names.
            if (address.length == 4) { // IPv4-mapped IPv6 is normalized by InetAddress.
                return ipv4Prefix(address[0] & 255, address[1] & 255, address[2] & 255);
            }
            return "%x:%x:%x::/48".formatted(group(address, 0), group(address, 2), group(address, 4));
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static String maskIpv4(String remote) {
        String[] octets = remote.split("\\.");
        int[] values = new int[4];
        for (int i = 0; i < values.length; i++) {
            values[i] = Integer.parseInt(octets[i]);
            if (values[i] > 255) {
                return null;
            }
        }
        return ipv4Prefix(values[0], values[1], values[2]);
    }

    private static String ipv4Prefix(int first, int second, int third) {
        return "%d.%d.%d.0/24".formatted(first, second, third);
    }

    private static int group(byte[] address, int index) {
        return ((address[index] & 255) << 8) | (address[index + 1] & 255);
    }

    private static byte[] mac(SecretKeySpec key, String value) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(key);
            return mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not protect audit attribution");
        }
    }
}
