package com.finflow.modules.auth.controller;

import com.finflow.config.JwtProperties;
import com.finflow.config.SecurityConfig;
import com.finflow.core.exception.GlobalExceptionHandler;
import com.finflow.core.exception.InvalidCredentialsException;
import com.finflow.core.security.JwtAuthenticationFilter;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.dto.response.TokenResponse;
import com.finflow.modules.auth.service.AuthService;
import com.finflow.modules.auth.service.PasswordResetService;
import com.finflow.modules.auth.service.SessionData;
import com.finflow.modules.auth.service.SessionService;
import com.finflow.modules.foundation.service.RbacIdentityPort;
import com.finflow.modules.rbac.persistence.RbacAccessRepository;
import com.finflow.modules.rbac.security.RbacPrivilegeEvaluator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringJUnitWebConfig(AuthControllerSessionTest.WebConfig.class)
class AuthControllerSessionTest {

    @Configuration
    @EnableWebMvc
    @Import({AuthController.class, SecurityConfig.class, JwtAuthenticationFilter.class, GlobalExceptionHandler.class,
            RbacPrivilegeEvaluator.class})
    static class WebConfig {
        @Bean
        AuthService authService() {
            return mock(AuthService.class);
        }

        @Bean
        SessionService sessionService() {
            return mock(SessionService.class);
        }

        @Bean
        RbacIdentityPort identities() {
            return mock(RbacIdentityPort.class);
        }

        @Bean
        RbacAccessRepository access() {
            return mock(RbacAccessRepository.class);
        }

        @Bean
        PasswordResetService passwordResetService() {
            return mock(PasswordResetService.class);
        }

        @Bean
        JwtTokenProvider jwtTokenProvider() {
            return new JwtTokenProvider(new JwtProperties());
        }
    }

    @Autowired private WebApplicationContext context;
    @Autowired private SessionService sessions;
    @Autowired private JwtTokenProvider tokens;
    @Autowired private RbacIdentityPort identities;
    @Autowired private RbacAccessRepository access;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        reset(sessions, identities, access);
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void refreshIsPublicAndReturnsTheTokenContractWithoutCaching() throws Exception {
        when(sessions.rotateRefreshToken("original", "127.0.0.1", "test-agent"))
                .thenReturn(new TokenResponse("access.jwt", "replacement", "Bearer", 900));

        mvc.perform(post("/api/v1/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                        .header(HttpHeaders.USER_AGENT, "test-agent").content("{\"refreshToken\":\"original\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.accessToken").value("access.jwt"))
                .andExpect(jsonPath("$.refreshToken").value("replacement"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900));
    }

    @Test
    void rejectedRefreshReturnsUnauthorized() throws Exception {
        when(sessions.rotateRefreshToken(eq("invalid"), eq("127.0.0.1"), isNull()))
                .thenThrow(new InvalidCredentialsException());
        mvc.perform(post("/api/v1/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"invalid\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
    }

    @Test
    void logoutTakesNoBodyAndUsesTheAuthenticatedAccountAndSession() throws Exception {
        var userId = UUID.randomUUID();
        String sessionId = UUID.randomUUID().toString();
        List<String> roles = List.of("SUPER_ADMIN");
        var session = new SessionData(sessionId, userId, "aes-key", "ACTIVE", roles, null, null);
        when(sessions.getSession(sessionId)).thenReturn(Optional.of(session));
        when(sessions.getReferenceSession(sessionId)).thenReturn(Optional.of(session));
        when(identities.find(userId)).thenReturn(Optional.of(new RbacIdentityPort.Account(userId, "ACTIVE", "END_USER", null)));
        when(access.effectivePrivileges(userId, "END_USER")).thenReturn(Set.of());
        String bearer = "Bearer " + tokens.generateAccessToken("opaque-user-id", "user@example.test", roles, sessionId);

        mvc.perform(post("/api/v1/auth/logout").header(HttpHeaders.AUTHORIZATION, bearer))
                .andExpect(status().isForbidden());
        verify(sessions, never()).logout(userId, sessionId);

        when(access.effectivePrivileges(userId, "END_USER")).thenReturn(Set.of("AUTH:LOGOUT"));
        mvc.perform(post("/api/v1/auth/logout").header(HttpHeaders.AUTHORIZATION, bearer))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("All account sessions revoked successfully."));

        verify(sessions).logout(userId, sessionId);
    }

    @Test
    void logoutRejectsMissingBearerAndMfaChallenge() throws Exception {
        mvc.perform(post("/api/v1/auth/logout")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/logout").header(HttpHeaders.AUTHORIZATION,
                        "Bearer " + tokens.generateMfaChallengeToken(UUID.randomUUID())))
                .andExpect(status().isUnauthorized());
        verifyNoInteractions(sessions);
    }

    @Test
    void protectedEndpointRejectsValidJwtWhoseSessionWasRevoked() throws Exception {
        String sessionId = UUID.randomUUID().toString();
        when(sessions.getSession(sessionId)).thenReturn(Optional.empty());
        String bearer = "Bearer " + tokens.generateAccessToken("opaque-user-id", "user@example.test", List.of(), sessionId);
        for (String path : List.of("/api/v1/auth/logout", "/api/v1/auth/mfa/setup")) {
            mvc.perform(post(path).header(HttpHeaders.AUTHORIZATION, bearer))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
        }
    }
}
