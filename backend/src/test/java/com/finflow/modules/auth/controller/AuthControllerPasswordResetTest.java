package com.finflow.modules.auth.controller;

import com.finflow.config.JwtProperties;
import com.finflow.config.SecurityConfig;
import com.finflow.core.exception.GlobalExceptionHandler;
import com.finflow.core.exception.InvalidOtpException;
import com.finflow.core.exception.PasswordResetCooldownException;
import com.finflow.core.security.JwtAuthenticationFilter;
import com.finflow.core.security.JwtTokenProvider;
import com.finflow.modules.auth.dto.request.PasswordResetConfirmRequest;
import com.finflow.modules.auth.dto.response.MessageResponse;
import com.finflow.modules.auth.service.AuthService;
import com.finflow.modules.auth.service.PasswordResetService;
import com.finflow.modules.auth.service.SessionService;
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

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringJUnitWebConfig(AuthControllerPasswordResetTest.WebConfig.class)
class AuthControllerPasswordResetTest {

    @Configuration
    @EnableWebMvc
    @Import({AuthController.class, SecurityConfig.class, JwtAuthenticationFilter.class, GlobalExceptionHandler.class})
    static class WebConfig {
        @Bean AuthService authService() { return mock(AuthService.class); }
        @Bean SessionService sessionService() { return mock(SessionService.class); }
        @Bean PasswordResetService passwordResetService() { return mock(PasswordResetService.class); }
        @Bean JwtTokenProvider jwtTokenProvider() { return new JwtTokenProvider(new JwtProperties()); }
    }

    @Autowired private WebApplicationContext context;
    @Autowired private PasswordResetService passwordResetService;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        reset(passwordResetService);
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void requestPasswordResetIsPublicAndReturnsUniformAcknowledgment() throws Exception {
        when(passwordResetService.requestReset("member@finflow.internal"))
                .thenReturn(new MessageResponse("If your email is registered, a password reset code has been sent."));

        mvc.perform(post("/api/v1/auth/password-reset/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"member@finflow.internal\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.message").value("If your email is registered, a password reset code has been sent."));
    }

    @Test
    void confirmPasswordResetReturnsOkAndValidatesInputsWithoutEchoingCredentials() throws Exception {
        when(passwordResetService.confirmReset(any(PasswordResetConfirmRequest.class)))
                .thenReturn(new MessageResponse("Password reset successful. All active sessions have been terminated."));

        mvc.perform(post("/api/v1/auth/password-reset/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"member@finflow.internal\",\"otp\":\"492019\",\"newPassword\":\"BrandNewP@ss2026!\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.message").value("Password reset successful. All active sessions have been terminated."));
        verify(passwordResetService).confirmReset(any(PasswordResetConfirmRequest.class));

        mvc.perform(post("/api/v1/auth/password-reset/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"member@finflow.internal\",\"otp\":\"bad\",\"newPassword\":\"weak\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.errors[?(@.field=='otp')].rejectedValue").value(org.hamcrest.Matchers.everyItem(org.hamcrest.Matchers.nullValue())))
                .andExpect(jsonPath("$.errors[?(@.field=='newPassword')].rejectedValue").value(org.hamcrest.Matchers.everyItem(org.hamcrest.Matchers.nullValue())));
        verifyNoMoreInteractions(passwordResetService);
    }

    @Test
    void confirmPasswordResetReturns400OnInvalidOtpAnd429WithRetryAfterOnCooldown() throws Exception {
        when(passwordResetService.confirmReset(any(PasswordResetConfirmRequest.class)))
                .thenThrow(new InvalidOtpException("Invalid or expired password reset code"))
                .thenThrow(new PasswordResetCooldownException(245));

        String body = "{\"email\":\"member@finflow.internal\",\"otp\":\"000000\",\"newPassword\":\"BrandNewP@ss2026!\"}";

        mvc.perform(post("/api/v1/auth/password-reset/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_OTP"));

        mvc.perform(post("/api/v1/auth/password-reset/confirm")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "245"))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("PASSWORD_RESET_COOLDOWN"));
    }
}
