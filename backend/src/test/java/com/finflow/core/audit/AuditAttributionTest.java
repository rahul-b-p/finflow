package com.finflow.core.audit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class AuditAttributionTest {

    private static final String KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    private final AuditAttribution attribution = new AuditAttribution(KEY);

    @AfterEach
    void clearContext() {
        RequestContextHolder.resetRequestAttributes();
        MDC.remove("clientIp");
    }

    @Test
    void actorsAreStableAcrossInstancesAndMissingActorsAreNotGuessed() {
        var actor = UUID.randomUUID();
        assertThat(attribution.protectedActor(actor)).matches("v1:[A-Za-z0-9_-]{43}")
                .isEqualTo(new AuditAttribution(KEY).protectedActor(actor))
                .isNotEqualTo(attribution.protectedActor(UUID.randomUUID()));
        assertThat(attribution.protectedActor(null)).isEqualTo("UNAVAILABLE");
        assertThat(attribution.maskedRemoteAddress()).isNull();
    }

    @ParameterizedTest
    @CsvSource(nullValues = "unavailable", value = {
            "192.0.2.23, 192.0.2.0/24", "192.0.2.251, 192.0.2.0/24", "::ffff:192.0.2.42, 192.0.2.0/24",
            "2001:0db8:00ab:0000:0:0:0:1, 2001:db8:ab::/48", "2001:db8:ab:ffff::2, 2001:db8:ab::/48",
            "2001:db8:ac::1, 2001:db8:ac::/48", "host.example.test, unavailable", "192.0.2.999, unavailable",
            "2001:db8::bad::bad, unavailable"})
    void masksOnlyValidServletRemoteAddresses(String remote, String expected) {
        var request = new MockHttpServletRequest();
        request.setRemoteAddr(remote);
        request.addHeader("X-Forwarded-For", "203.0.113.10");
        request.addHeader("Forwarded", "for=203.0.113.10");
        MDC.put("clientIp", "203.0.113.10");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        assertThat(attribution.maskedRemoteAddress()).isEqualTo(expected);
    }
}
