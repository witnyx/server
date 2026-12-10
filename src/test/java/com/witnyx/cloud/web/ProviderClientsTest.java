package com.witnyx.cloud.web;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

/**
 * The timed clients of the sign-in's calls to the provider (plan C5B1, ruling 8 and amendment A12), without Spring:
 * the ID token's decoder, built as Spring Security's own factory builds it, against keys answered by a mock server;
 * and the JDK client, built at the first call with the connect timeout. {@code SignInTimeoutTest} shows the read
 * timeout end to end, and {@code SignInFlowTest} every wrong token.
 */
class ProviderClientsTest {

    private static final String ISSUER = "https://idp.example.com/realms/rl";
    private static final String JWKS = ISSUER + "/certs";
    private static final String CLIENT_ID = "witnyx";
    private static final RSAKey KEY = key();

    private static RSAKey key() {
        try {
            return new RSAKeyGenerator(2048).keyID("provider-clients-test").generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static WebProperties web(Duration connectTimeout, Duration readTimeout) {
        return new WebProperties(true, URI.create("https://app.example.com"), new WebProperties.Oidc(ISSUER,
                URI.create(ISSUER + "/auth"), URI.create(ISSUER + "/token"), URI.create(JWKS), null, CLIENT_ID,
                "client-secret", connectTimeout, readTimeout), false, null, null);
    }

    private static ClientRegistration registration(String jwkSetUri) {
        return ClientRegistration.withRegistrationId(SignIn.REGISTRATION_ID)
                .clientId(CLIENT_ID)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://app.example.com/login/oauth2/code/oidc")
                .scope("openid", "email")
                .authorizationUri(ISSUER + "/auth")
                .tokenUri(ISSUER + "/token")
                .jwkSetUri(jwkSetUri)
                .issuerUri(ISSUER)
                .build();
    }

    /** The decoder for the registration, its keys answered by a mock server as often as asked. */
    private static JwtDecoder decoder() {
        RestTemplate keys = new RestTemplate();
        MockRestServiceServer.bindTo(keys).build()
                .expect(ExpectedCount.manyTimes(), requestTo(JWKS))
                .andRespond(withSuccess(new JWKSet(KEY.toPublicJWK()).toString(), MediaType.APPLICATION_JSON));
        return ProviderClients.decoder(registration(JWKS), keys);
    }

    /** An ID token of this client, issued now, with {@code type}, signed with {@code algorithm}, then changed. */
    private static String idToken(JOSEObjectType type, JWSAlgorithm algorithm, UnaryOperator<JWTClaimsSet.Builder> change)
            throws JOSEException {
        Instant now = Instant.now();
        JWTClaimsSet claims = change.apply(new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject("subject-1")
                .audience(CLIENT_ID)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofMinutes(5))))
                .claim("email_verified", "true")).build();
        SignedJWT token = new SignedJWT(new JWSHeader.Builder(algorithm).keyID(KEY.getKeyID()).type(type).build(),
                claims);
        token.sign(new RSASSASigner(KEY));
        return token.serialize();
    }

    @Test
    void aCorrectIdTokenIsDecodedWithTheDefaultClaimConverter() throws JOSEException {
        Jwt jwt = decoder().decode(idToken(JOSEObjectType.JWT, JWSAlgorithm.RS256, claims -> claims));

        assertThat(jwt.getSubject()).isEqualTo("subject-1");
        assertThat(jwt.getClaims().get("email_verified")).isEqualTo(Boolean.TRUE);
    }

    /** Amendment A12: the {@code typ} check of Spring's own validators: an access token is not an ID token. */
    @Test
    void anIdTokenTypedAsAnAccessTokenIsRefused() throws JOSEException {
        String token = idToken(new JOSEObjectType("at+jwt"), JWSAlgorithm.RS256, claims -> claims);

        assertThatThrownBy(() -> decoder().decode(token)).isInstanceOf(JwtException.class);
    }

    @Test
    void onlyRs256IsAccepted() throws JOSEException {
        String token = idToken(JOSEObjectType.JWT, JWSAlgorithm.RS512, claims -> claims);

        assertThatThrownBy(() -> decoder().decode(token)).isInstanceOf(JwtException.class);
    }

    @Test
    void theOidcChecksRefuseAnotherAudienceAndIssuer() throws JOSEException {
        String audience = idToken(JOSEObjectType.JWT, JWSAlgorithm.RS256, claims -> claims.audience("another"));
        String issuer = idToken(JOSEObjectType.JWT, JWSAlgorithm.RS256, claims -> claims.issuer(ISSUER + "/other"));

        assertThatThrownBy(() -> decoder().decode(audience)).isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> decoder().decode(issuer)).isInstanceOf(JwtException.class);
    }

    @Test
    void theTimestampChecksRefuseAnExpiredToken() throws JOSEException {
        Instant past = Instant.now().minus(Duration.ofMinutes(20));
        String expired = idToken(JOSEObjectType.JWT, JWSAlgorithm.RS256, claims -> claims
                .issueTime(Date.from(past)).expirationTime(Date.from(past.plus(Duration.ofMinutes(10)))));

        assertThatThrownBy(() -> decoder().decode(expired)).isInstanceOf(JwtException.class);
    }

    /** As Spring Security's own factory: no JWK set address, no decoder, and the same error code. */
    @Test
    void aRegistrationWithoutAJwkSetAddressHasNoDecoder() {
        ClientRegistration withoutKeys = registration(null);
        ProviderClients clients = new ProviderClients(web(Duration.ofSeconds(5), Duration.ofSeconds(10)));

        assertThatThrownBy(() -> clients.idTokenDecoders().createDecoder(withoutKeys))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class, e -> assertThat(
                        e.getError().getErrorCode()).isEqualTo(ProviderClients.MISSING_SIGNATURE_VERIFIER)
                        .isEqualTo("missing_signature_verifier"));
        assertThatThrownBy(() -> new OidcIdTokenDecoderFactory().createDecoder(withoutKeys))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class, e -> assertThat(
                        e.getError().getErrorCode()).isEqualTo("missing_signature_verifier"));
    }

    /** As Spring Security 7.1's own factory: a new decoder for each sign-in, so the keys are read each time. */
    @Test
    void eachSignInGetsANewDecoder() {
        ProviderClients clients = new ProviderClients(web(Duration.ofSeconds(5), Duration.ofSeconds(10)));

        JwtDecoder first = clients.idTokenDecoders().createDecoder(registration(JWKS));
        JwtDecoder second = clients.idTokenDecoders().createDecoder(registration(JWKS));

        assertThat(first).isInstanceOf(NimbusJwtDecoder.class).isNotSameAs(second);
    }

    @Test
    void theJdkClientHasTheConnectTimeoutAndIsBuiltOnce() {
        ProviderClients clients = new ProviderClients(web(Duration.ofSeconds(3), Duration.ofSeconds(4)));

        assertThat(clients.client().connectTimeout()).contains(Duration.ofSeconds(3));
        assertThat(clients.client()).isSameAs(clients.client());
    }

    /**
     * Amendment A12 and ruling 12: building the three clients reads no timeout, so a timeout that failed its check
     * stops nothing while the web is off; only a call to the provider, which needs the web on, builds the JDK client,
     * which refuses a zero connect timeout.
     */
    @Test
    void theClientsAreBuiltWithoutReadingATimeout() {
        ProviderClients clients = new ProviderClients(web(Duration.ZERO, Duration.ZERO));

        assertThat(clients.tokenResponses()).isNotNull();
        assertThat(clients.providerUsers()).isNotNull();
        assertThat(clients.idTokenDecoders()).isNotNull();
        assertThatThrownBy(clients::client).isInstanceOf(IllegalArgumentException.class);
    }
}
