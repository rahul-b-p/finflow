package com.finflow.core.logging;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.LoggingEvent;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PiiMaskingPatternLayoutTest {

    private final PiiMaskingPatternLayout converter = new PiiMaskingPatternLayout();

    @Test
    void masksPasswordsOtpsSecretsTokensAndPiiInLogs() {
        LoggerContext ctx = new LoggerContext();
        Logger logger = ctx.getLogger(PiiMaskingPatternLayoutTest.class);
        converter.setContext(ctx);
        converter.start();

        String raw = "Auth event email=alice@example.com phone=+15551234567 "
                + "{\"password\":\"Pass123!\",\"otp\":\"492019\",\"secret\":\"JBSWY3DPEHPK3PXP\","
                + "\"refreshToken\":\"ff_ref_1234567890abcdef\"} "
                + "otp=654321 secret=ABCDEF refreshToken=ff_ref_deadbeef token=ff_ref_standalone99 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def";
        LoggingEvent event = new LoggingEvent("com.finflow.Test", logger, Level.INFO, raw, null, null);

        String masked = converter.convert(event);

        assertThat(masked)
                .doesNotContain("alice@example.com")
                .doesNotContain("Pass123!")
                .doesNotContain("492019")
                .doesNotContain("654321")
                .doesNotContain("JBSWY3DPEHPK3PXP")
                .doesNotContain("ABCDEF")
                .doesNotContain("ff_ref_1234567890abcdef")
                .doesNotContain("ff_ref_deadbeef")
                .doesNotContain("ff_ref_standalone99")
                .doesNotContain("eyJhbGciOiJIUzI1NiJ9.abc.def")
                .contains("[EMAIL_MASKED]")
                .contains("[TOKEN_MASKED]")
                .contains("[CREDENTIAL_MASKED]")
                .contains("[REFRESH_TOKEN_MASKED]");
    }
}
