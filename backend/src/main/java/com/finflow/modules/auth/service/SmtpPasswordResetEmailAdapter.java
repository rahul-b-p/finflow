package com.finflow.modules.auth.service;

import com.finflow.config.PasswordResetMailProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Delivers password reset codes to a configured SMTP mail server or test mail sink (e.g. Mailpit).
 * When no SMTP host is configured, suppresses outbound network delivery without logging PII or OTPs.
 */
@Component
public class SmtpPasswordResetEmailAdapter implements PasswordResetEmailPort {

    private static final Logger log = LoggerFactory.getLogger(SmtpPasswordResetEmailAdapter.class);
    private static final int CONNECT_TIMEOUT_MS = 3000;
    private static final int READ_TIMEOUT_MS = 5000;

    private final PasswordResetMailProperties properties;

    public SmtpPasswordResetEmailAdapter(PasswordResetMailProperties properties) {
        this.properties = properties;
    }

    @Override
    public void sendPasswordResetOtp(String recipientEmail, String otp, Duration expiresIn) {
        if (!properties.smtpConfigured()) {
            log.debug("Password reset mail sink is not configured; skipping SMTP delivery");
            return;
        }
        String sanitizedRecipient = stripControlChars(recipientEmail);
        String sanitizedFrom = stripControlChars(properties.resolvedFrom());
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(properties.smtpHost().trim(), properties.resolvedPort()), CONNECT_TIMEOUT_MS);
            socket.setSoTimeout(READ_TIMEOUT_MS);
            var reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            var writer = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));

            expectCode(reader, 220);
            command(writer, reader, "HELO finflow.local", 250);
            command(writer, reader, "MAIL FROM:<" + sanitizedFrom + ">", 250);
            command(writer, reader, "RCPT TO:<" + sanitizedRecipient + ">", 250);
            command(writer, reader, "DATA", 354);

            long minutes = Math.max(1, expiresIn.toMinutes());
            writer.write("From: FinFlow Security <" + sanitizedFrom + ">\r\n");
            writer.write("To: <" + sanitizedRecipient + ">\r\n");
            writer.write("Subject: FinFlow Password Reset Code\r\n");
            writer.write("Content-Type: text/plain; charset=UTF-8\r\n");
            writer.write("\r\n");
            writer.write("Your FinFlow password reset code is: " + otp + "\r\n");
            writer.write("This code expires in " + minutes + " minutes.\r\n");
            writer.write(".\r\n");
            writer.flush();
            expectCode(reader, 250);
            command(writer, reader, "QUIT", 221);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to deliver password reset code to mail sink", ex);
        }
    }

    private static void command(BufferedWriter writer, BufferedReader reader, String cmd, int expectedCode) throws IOException {
        writer.write(cmd + "\r\n");
        writer.flush();
        expectCode(reader, expectedCode);
    }

    private static void expectCode(BufferedReader reader, int expectedCode) throws IOException {
        String prefix = Integer.toString(expectedCode);
        String line;
        while ((line = reader.readLine()) != null) {
            if (!line.startsWith(prefix)) {
                throw new IOException("Unexpected SMTP response: " + line);
            }
            if (line.length() < 4 || line.charAt(3) != '-') {
                return;
            }
        }
        throw new IOException("Unexpected end of SMTP stream");
    }

    private static String stripControlChars(String value) {
        return value == null ? "" : value.replaceAll("[\\r\\n<>]", "").trim();
    }
}
