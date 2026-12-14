package com.finflow.core.logging;

import ch.qos.logback.classic.pattern.MessageConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class PiiMaskingPatternLayout extends MessageConverter {

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern PHONE_PATTERN = Pattern.compile(
            "(\\+?\\d{1,3}[-.\\s]?)?(\\(?\\d{3}\\)?[-.\\s]?)?\\d{3}[-.\\s]?\\d{4}"
    );

    private static final Pattern BEARER_TOKEN_PATTERN = Pattern.compile(
            "Bearer\\s+[A-Za-z0-9\\-._~+/]+=*",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern REFRESH_TOKEN_VALUE_PATTERN = Pattern.compile(
            "ff_ref_[A-Za-z0-9_-]+"
    );

    private static final Pattern OTPAUTH_URI_PATTERN = Pattern.compile(
            "otpauth://[^\\s\"']+",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SENSITIVE_JSON_FIELD_PATTERN = Pattern.compile(
            "\"(password|newPassword|otp|secret|refreshToken|accessToken|mfaToken)\"\\s*:\\s*\"[^\"]+\"",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SENSITIVE_KV_FIELD_PATTERN = Pattern.compile(
            "\\b(password|newPassword|otp|secret|refreshToken|accessToken|mfaToken)\\s*=\\s*([^\\s,;\\]}]+)",
            Pattern.CASE_INSENSITIVE
    );

    @Override
    public String convert(ILoggingEvent event) {
        String in = super.convert(event);
        if (in == null || in.isEmpty()) {
            return in;
        }

        String masked = in;

        Matcher bearerMatcher = BEARER_TOKEN_PATTERN.matcher(masked);
        if (bearerMatcher.find()) {
            masked = bearerMatcher.replaceAll("Bearer [TOKEN_MASKED]");
        }

        Matcher refreshMatcher = REFRESH_TOKEN_VALUE_PATTERN.matcher(masked);
        if (refreshMatcher.find()) {
            masked = refreshMatcher.replaceAll("[REFRESH_TOKEN_MASKED]");
        }

        Matcher otpAuthMatcher = OTPAUTH_URI_PATTERN.matcher(masked);
        if (otpAuthMatcher.find()) {
            masked = otpAuthMatcher.replaceAll("[OTPAUTH_URI_MASKED]");
        }

        Matcher jsonMatcher = SENSITIVE_JSON_FIELD_PATTERN.matcher(masked);
        if (jsonMatcher.find()) {
            masked = jsonMatcher.replaceAll("\"$1\":\"[CREDENTIAL_MASKED]\"");
        }

        Matcher kvMatcher = SENSITIVE_KV_FIELD_PATTERN.matcher(masked);
        if (kvMatcher.find()) {
            masked = kvMatcher.replaceAll("$1=[CREDENTIAL_MASKED]");
        }

        Matcher emailMatcher = EMAIL_PATTERN.matcher(masked);
        if (emailMatcher.find()) {
            masked = emailMatcher.replaceAll("[EMAIL_MASKED]");
        }

        Matcher phoneMatcher = PHONE_PATTERN.matcher(masked);
        if (phoneMatcher.find()) {
            masked = phoneMatcher.replaceAll("[PHONE_MASKED]");
        }

        return masked;
    }
}
