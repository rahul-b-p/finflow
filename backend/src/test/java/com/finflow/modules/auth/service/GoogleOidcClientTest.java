package com.finflow.modules.auth.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finflow.config.GoogleOAuth2Properties;
import com.finflow.core.exception.GoogleSignInException;
import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class GoogleOidcClientTest {
    private static final KeyPair KEY = Jwts.SIG.RS256.keyPair().build();
    private static final KeyPair OTHER_KEY = Jwts.SIG.RS256.keyPair().build();
    private static final String ISSUER = "https://accounts.google.com";
    private final ObjectMapper json = new ObjectMapper();

    @Test
    void exchangesCodeAndVerifiesSignedClaims() throws Exception {
        var client = client(token(KEY, ISSUER, "client", 90, "nonce", true, "member@workspace.test", "workspace.test"));
        var profile = client.exchange("code", "pkce verifier", "nonce");
        assertThat(profile.subject()).isEqualTo("subject");
        assertThat(profile.email()).isEqualTo("member@workspace.test");
        assertThat(profile.emailAuthoritative()).isTrue();
    }

    @Test
    void verifiedExternalEmailIsNotAuthoritative() throws Exception {
        var client = client(token(KEY, ISSUER, "client", 90, "nonce", true, "member@example.test", null));
        assertThat(client.exchange("code", "pkce verifier", "nonce").emailAuthoritative()).isFalse();
    }

    @Test
    void rejectsInvalidSignatureIssuerAudienceExpiryNonceAndVerificationFlag() throws Exception {
        for (String token : new String[]{
                token(OTHER_KEY, ISSUER, "client", 90, "nonce", true, "member@gmail.com", null),
                token(KEY, "https://other.test", "client", 90, "nonce", true, "member@gmail.com", null),
                token(KEY, ISSUER, "other-client", 90, "nonce", true, "member@gmail.com", null),
                token(KEY, ISSUER, "client", -90, "nonce", true, "member@gmail.com", null),
                token(KEY, ISSUER, "client", 90, "wrong-nonce", true, "member@gmail.com", null),
                token(KEY, ISSUER, "client", 90, "nonce", false, "member@gmail.com", null),
                token(KEY, ISSUER, "client", 90, "nonce", "true", "member@gmail.com", null)}) {
            var client = client(token);
            assertThatThrownBy(() -> client.exchange("code", "pkce verifier", "nonce"))
                    .isInstanceOf(GoogleSignInException.class).hasNoCause();
        }
    }

    @SuppressWarnings("unchecked")
    private GoogleOidcClient client(String token) throws Exception {
        HttpClient http = mock(HttpClient.class);
        RSAPublicKey pub = (RSAPublicKey) KEY.getPublic();
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String jwks = json.writeValueAsString(Map.of("keys", new Object[]{Map.of("kid", "kid", "kty", "RSA",
                "alg", "RS256", "use", "sig", "n", b64.encodeToString(pub.getModulus().toByteArray()),
                "e", b64.encodeToString(pub.getPublicExponent().toByteArray()))}));
        when(http.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenAnswer(call -> {
            HttpRequest request = call.getArgument(0);
            HttpResponse<String> response = mock(HttpResponse.class);
            when(response.statusCode()).thenReturn(200);
            if (request.uri().toString().equals("https://oauth2.googleapis.com/token")) {
                assertThat(request.method()).isEqualTo("POST");
                var body = new java.util.concurrent.CompletableFuture<String>();
                request.bodyPublisher().orElseThrow().subscribe(new java.util.concurrent.Flow.Subscriber<>() {
                    private final java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
                    public void onSubscribe(java.util.concurrent.Flow.Subscription subscription) { subscription.request(Long.MAX_VALUE); }
                    public void onNext(java.nio.ByteBuffer bytes) { while (bytes.hasRemaining()) output.write(bytes.get()); }
                    public void onError(Throwable error) { body.completeExceptionally(error); }
                    public void onComplete() { body.complete(output.toString(java.nio.charset.StandardCharsets.UTF_8)); }
                });
                assertThat(body.get(1, java.util.concurrent.TimeUnit.SECONDS)).contains("code=code",
                        "code_verifier=pkce+verifier", "client_secret=test-secret", "grant_type=authorization_code");
                when(response.body()).thenReturn(json.writeValueAsString(Map.of("id_token", token)));
            } else {
                assertThat(request.uri().toString()).isEqualTo("https://www.googleapis.com/oauth2/v3/certs");
                when(response.body()).thenReturn(jwks);
            }
            return response;
        });
        return new GoogleOidcClient(new GoogleOAuth2Properties("client", "test-secret",
                "https://app.example.test/oauth2/google/callback"), json, http);
    }

    private String token(KeyPair key, String issuer, String audience, int expiry, String nonce, Object verified,
                         String email, String hostedDomain) {
        return Jwts.builder().header().keyId("kid").and().signWith(key.getPrivate(), Jwts.SIG.RS256)
                .issuer(issuer).subject("subject").audience().add(audience).and()
                .expiration(Date.from(Instant.now().plusSeconds(expiry))).claim("nonce", nonce)
                .claim("email_verified", verified).claim("email", email).claim("hd", hostedDomain).compact();
    }
}
