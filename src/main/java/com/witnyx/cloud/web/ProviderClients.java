package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestOperations;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;

/**
 * The calls the sign-in makes to the provider, each with a connect timeout and a read timeout (plan C5B1, ruling 8
 * and amendment A12): {@code witnyx.web.oidc.connect-timeout} to connect, and
 * {@code witnyx.web.oidc.read-timeout} from sending a call to the end of its answer. Spring Security's own
 * clients have none for the token request and UserInfo, and 30 seconds for the keys. A call that takes longer fails
 * the sign-in, which sends the browser to {@code /?signin=failed}.
 * <ul>
 *   <li>The token request: Spring Security's {@link RestClientAuthorizationCodeTokenResponseClient}, given a
 *       {@link RestClient} with the timeouts and the same message converters and error handler as its own.</li>
 *   <li>The keys that sign ID tokens: {@link #idTokenDecoders()}, which builds each decoder as Spring Security's
 *       {@link OidcIdTokenDecoderFactory} does, with a {@link RestOperations} that has the timeouts.</li>
 *   <li>UserInfo: Spring Security's {@link OidcUserService} over a {@link DefaultOAuth2UserService} whose
 *       {@link RestTemplate} has the timeouts and keeps the user service's own error handler.</li>
 * </ul>
 * The three share one JDK client. It is built at the first call to the provider, which only a sign-in makes, so
 * while the web is off, or turned off by a setting that failed its check (ruling 12), no client exists and a
 * timeout that failed its check never reaches it.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class ProviderClients {

    /** The error code of a registration with no JWK set address, as Spring Security's own factory answers. */
    static final String MISSING_SIGNATURE_VERIFIER = "missing_signature_verifier";

    private final Duration connectTimeout;
    private final Duration readTimeout;

    /** The JDK client behind every call; null until the first call. Guarded by {@code this}. */
    private @Nullable HttpClient client;

    /** The calls through {@link #client}, with the read timeout; null until the first call. Guarded by {@code this}. */
    private @Nullable JdkClientHttpRequestFactory calls;

    public ProviderClients(WebProperties properties) {
        this.connectTimeout = properties.oidc().connectTimeout();
        this.readTimeout = properties.oidc().readTimeout();
    }

    /** The token request, with the timeouts. */
    @Bean
    OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenResponses() {
        RestClientAuthorizationCodeTokenResponseClient tokens = new RestClientAuthorizationCodeTokenResponseClient();
        tokens.setRestClient(RestClient.builder()
                .requestFactory(this::createRequest)
                .configureMessageConverters(converters -> converters
                        .addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler())
                .build());
        return tokens;
    }

    /** The provider's user: the ID token's claims and, when its address is set, UserInfo, read with the timeouts. */
    @Bean
    OidcUserService providerUsers() {
        RestTemplate userInfo = new RestTemplate(this::createRequest);
        userInfo.setErrorHandler(new OAuth2ErrorResponseErrorHandler());
        DefaultOAuth2UserService users = new DefaultOAuth2UserService();
        users.setRestOperations(userInfo);
        OidcUserService oidc = new OidcUserService();
        oidc.setOauth2UserService(users);
        return oidc;
    }

    /**
     * The ID token's decoder for a registration, as Spring Security 7.1's {@link OidcIdTokenDecoderFactory} builds
     * it (amendment A12), with the keys read through the timeouts: RS256 only; the timestamps, the {@code typ}
     * header, the X.509 thumbprint and the OIDC checks (issuer, audience, authorized party, expiry, issue time) as
     * {@link JwtValidators#createDefaultWithValidators} adds them to {@link OidcIdTokenValidator}; and the default
     * claim converter. Spring Security picks this bean up for the OIDC sign-in, which takes a decoder factory from
     * the context only. Like Spring's factory, it builds a new decoder for each sign-in, so the keys are read each
     * time and a new key at the provider counts at once.
     */
    @Bean
    JwtDecoderFactory<ClientRegistration> idTokenDecoders() {
        RestTemplate keys = new RestTemplate(this::createRequest);
        return registration -> decoder(registration, keys);
    }

    /**
     * The decoder of {@link #idTokenDecoders()} for {@code registration}, reading the keys through {@code keys}.
     *
     * @throws OAuth2AuthenticationException with {@code missing_signature_verifier} when the registration has no JWK
     *                                       set address, as Spring's factory does
     */
    static JwtDecoder decoder(ClientRegistration registration, RestOperations keys) {
        String jwkSetUri = registration.getProviderDetails().getJwkSetUri();
        if (jwkSetUri == null || jwkSetUri.isBlank()) {
            OAuth2Error error = new OAuth2Error(MISSING_SIGNATURE_VERIFIER,
                    "the client registration has no JWK set address", null);
            throw new OAuth2AuthenticationException(error, error.toString());
        }
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri)
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .restOperations(keys)
                .build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(new OidcIdTokenValidator(registration)));
        decoder.setClaimSetConverter(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverter());
        return decoder;
    }

    /** The JDK client with the connect timeout, built at the first call. */
    synchronized HttpClient client() {
        if (client == null) {
            client = HttpClient.newBuilder().connectTimeout(connectTimeout).build();
        }
        return client;
    }

    /** One call to the provider, through the shared client, with the read timeout. */
    private ClientHttpRequest createRequest(URI uri, HttpMethod method) throws IOException {
        return calls().createRequest(uri, method);
    }

    private synchronized JdkClientHttpRequestFactory calls() {
        if (calls == null) {
            calls = new JdkClientHttpRequestFactory(client());
            calls.setReadTimeout(readTimeout);
        }
        return calls;
    }
}
