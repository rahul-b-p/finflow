package com.finflow.modules.auth.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.config.GoogleOAuth2Properties;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import java.util.concurrent.atomic.AtomicReference;

@TestConfiguration(proxyBeanMethods = false)
public class GoogleOidcTestSupport {

    public static class Stub {
        private final AtomicReference<GoogleOidcClient.Profile> next = new AtomicReference<>();

        public void expectProfile(String subject, String email, String firstName, String lastName) {
            next.set(new GoogleOidcClient.Profile(subject, email, firstName, lastName, true));
        }

        GoogleOidcClient.Profile consume() {
            GoogleOidcClient.Profile profile = next.get();
            if (profile == null) {
                throw new IllegalStateException("No Google OIDC test profile configured");
            }
            return profile;
        }
    }

    @Bean
    public Stub googleOidcStub() {
        return new Stub();
    }

    @Bean
    @Primary
    GoogleOidcClient stubGoogleOidcClient(GoogleOAuth2Properties properties, ObjectMapper json, Stub stub) {
        return new GoogleOidcClient(properties, json) {
            @Override
            Profile exchange(String code, String verifier, String nonce) {
                return stub.consume();
            }
        };
    }
}
