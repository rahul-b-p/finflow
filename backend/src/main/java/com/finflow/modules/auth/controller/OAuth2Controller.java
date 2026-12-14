package com.finflow.modules.auth.controller;

import com.finflow.config.GoogleOAuth2Properties;
import com.finflow.core.exception.GoogleSignInException;
import com.finflow.modules.auth.dto.request.OAuth2CallbackRequest;
import com.finflow.modules.auth.service.GoogleOAuth2Service;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth/oauth2/google")
@Tag(name = "Federated Authentication")
public class OAuth2Controller {
    private static final String COOKIE = "finflow_google_attempt";
    private final GoogleOAuth2Service google;
    private final GoogleOAuth2Properties properties;

    public OAuth2Controller(GoogleOAuth2Service google, GoogleOAuth2Properties properties) {
        this.google = google;
        this.properties = properties;
    }

    @GetMapping
    @PreAuthorize("permitAll()")
    @Operation(operationId = "startGoogleSignIn", summary = "Start Google sign-in")
    public ResponseEntity<Void> start(HttpServletRequest request) {
        var start = google.start();
        boolean secure = secure(request);
        var cookie = ResponseCookie.from(cookieName(secure), start.browserBinding())
                .httpOnly(true).secure(secure).sameSite("Lax").path(secure ? "/" : "/api/v1/auth/oauth2/google")
                .maxAge(start.ttl()).build();
        return ResponseEntity.status(HttpStatus.FOUND).location(start.location())
                .header(HttpHeaders.SET_COOKIE, cookie.toString()).header("Referrer-Policy", "no-referrer")
                .cacheControl(CacheControl.noStore()).build();
    }

    @PostMapping("/callback")
    @PreAuthorize("permitAll()")
    @Operation(operationId = "handleGoogleCallback", summary = "Google OAuth2 callback and token exchange")
    public ResponseEntity<?> callback(@Valid @RequestBody OAuth2CallbackRequest body, HttpServletRequest request) {
        String browser = browserBinding(request, cookieName(secure(request)));
        String agent = request.getHeader("User-Agent");
        var result = google.callback(body, browser, request.getRemoteAddr(), agent == null ? "Unknown" : agent);
        if (result instanceof GoogleOAuth2Service.Registered registered) {
            return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore()).body(registered.response());
        }
        var signedIn = (GoogleOAuth2Service.SignedIn) result;
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(signedIn.response());
    }

    private boolean secure(HttpServletRequest request) {
        return request.isSecure() || properties.httpsRedirect();
    }

    private static String cookieName(boolean secure) {
        // The HTTPS cookie cannot be planted by a sibling domain or narrowed to a shadowing path.
        return secure ? "__Host-" + COOKIE : COOKIE;
    }

    private static String browserBinding(HttpServletRequest request, String name) {
        String binding = null;
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if (name.equals(cookie.getName())) {
                    if (binding != null) {
                        throw GoogleSignInException.invalidAttempt();
                    }
                    binding = cookie.getValue();
                }
            }
        }
        return binding;
    }
}
