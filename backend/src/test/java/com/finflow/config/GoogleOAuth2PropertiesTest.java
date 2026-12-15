package com.finflow.config;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class GoogleOAuth2PropertiesTest {
    private static final String PREFIX = "finflow.auth.google.";
    private static final String CALLBACK = "/oauth2/google/callback";
    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(GoogleConfiguration.class);

    @ParameterizedTest
    @CsvSource({"client-id, GOOGLE_CLIENT_ID", "client-secret, GOOGLE_CLIENT_SECRET", "redirect-uri, GOOGLE_REDIRECT_URI"})
    void refusesStartupWhenRequiredSettingIsMissing(String setting, String envVar) {
        configured("https://app.example.test" + CALLBACK).withPropertyValues(PREFIX + setting + "=")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasRootCauseMessage(envVar + " must be set"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example.test/callback", "https://app.example.test/api/v1/auth/oauth2/google/callback",
            "http://app.example.test/oauth2/google/callback", "https://app.example.test/oauth2/google/callback?x=1", "not a URI"})
    void refusesStartupWhenRedirectDoesNotPointToFrontendCallback(String redirect) {
        configured(redirect).run(context -> assertThat(context).hasFailed().getFailure().rootCause()
                .hasMessageContaining("GOOGLE_REDIRECT_URI").hasMessageContaining(CALLBACK));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example.test", "http://localhost:8080", "http://127.0.0.1:5173"})
    void startsWithAValidFrontendCallback(String origin) {
        configured(origin + CALLBACK).run(context -> assertThat(context).hasSingleBean(GoogleOAuth2Properties.class));
    }

    private ApplicationContextRunner configured(String redirect) {
        return contextRunner.withPropertyValues(PREFIX + "client-id=test-client", PREFIX + "client-secret=test-secret",
                PREFIX + "redirect-uri=" + redirect);
    }

    @EnableConfigurationProperties(GoogleOAuth2Properties.class)
    static class GoogleConfiguration { }
}
