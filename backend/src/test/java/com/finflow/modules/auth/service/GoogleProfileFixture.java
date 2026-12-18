package com.finflow.modules.auth.service;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Stubs only the package-private external exchange; browser binding and identity handling stay real. */
@TestConfiguration(proxyBeanMethods = false)
public class GoogleProfileFixture {
    private final GoogleOidcClient client = mock(GoogleOidcClient.class);

    @Bean
    @Primary
    GoogleOidcClient fixtureGoogleOidcClient() {
        return client;
    }

    public void respondWith(String code, String subject, String email) {
        when(client.exchange(eq(code), anyString(), anyString()))
                .thenReturn(new GoogleOidcClient.Profile(subject, email, "Synthetic", "Google", true));
    }
}
