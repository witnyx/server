package com.witnyx.cloud.demo;

import com.witnyx.cloud.web.WebProperties;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.security.web.header.writers.StaticHeadersWriter;
import org.springframework.security.web.savedrequest.NullRequestCache;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;

/**
 * The demo's web addresses (plan M9c, rulings M9c-2, M9c-4 and M9c-5): its provider, the security chain of its own
 * addresses, and the filter that moves {@code localhost} to the base URL.
 */
@Configuration(proxyBeanMethods = false)
@Profile("demo")
public class DemoWebConfig {

    /** Ruling M9c-4: the demo's pages load nothing and post only to themselves. */
    static final String CONTENT_SECURITY_POLICY =
            "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

    /** The answer to an address or method under {@code /demo} that the chain does not permit. */
    static final String NOT_FOUND_PAGE = "Not found.\n";

    /**
     * A fifth chain, first of all, for {@code /demo} and everything under it (ruling M9c-4): it keeps no session,
     * checks no CSRF token and sets no cookie. It permits the provider's four addresses and the timestamp authority's,
     * and answers {@code 404} to everything else, itself, with no error dispatch. Every answer carries exactly
     * these headers of the chain's: the content security policy above, {@code Cache-Control: no-store} and
     * {@code Referrer-Policy: no-referrer}.
     */
    @Bean
    @Order(0)
    SecurityFilterChain demoChain(HttpSecurity http) {
        return http
                .securityMatcher("/demo/**")
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers(HttpMethod.GET, DemoOidcController.AUTHORIZE_PATH,
                                DemoOidcController.JWKS_PATH).permitAll()
                        .requestMatchers(HttpMethod.POST, DemoOidcController.AUTHORIZE_PATH,
                                DemoOidcController.TOKEN_PATH, DemoTimestampController.PATH).permitAll()
                        .anyRequest().denyAll())
                .csrf(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(cache -> cache.requestCache(new NullRequestCache()))
                .headers(headers -> headers
                        .defaultsDisabled()
                        .contentSecurityPolicy(policy -> policy.policyDirectives(CONTENT_SECURITY_POLICY))
                        .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.NO_REFERRER))
                        .addHeaderWriter(new StaticHeadersWriter(HttpHeaders.CACHE_CONTROL,
                                CacheControl.noStore().getHeaderValue())))
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint((request, response, refused) -> notFound(response))
                        .accessDeniedHandler((request, response, refused) -> notFound(response)))
                .build();
    }

    /**
     * The provider, with this start's code and the sign-in's own settings: the issuer, the client and the redirect
     * address, which is the base URL and {@link WebProperties#REDIRECT_PATH}, exactly as the sign-in sends it.
     */
    @Bean
    DemoOidcProvider demoOidcProvider(WebProperties web, DemoSignInCode code, Clock clock) {
        WebProperties.Oidc oidc = web.oidc();
        return new DemoOidcProvider(oidc.issuer(), oidc.clientId(), oidc.clientSecret(),
                URI.create(web.redirectUri()), code, clock, new SecureRandom());
    }

    /** First of all filters, for requests only. */
    @Bean
    FilterRegistrationBean<DemoLocalhostFilter> demoLocalhostFilter(WebProperties web) {
        FilterRegistrationBean<DemoLocalhostFilter> registration =
                new FilterRegistrationBean<>(new DemoLocalhostFilter(web.baseUrl()));
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        registration.setDispatcherTypes(DispatcherType.REQUEST);
        return registration;
    }

    private static void notFound(HttpServletResponse response) throws IOException {
        byte[] page = NOT_FOUND_PAGE.getBytes(StandardCharsets.UTF_8);
        response.setStatus(HttpServletResponse.SC_NOT_FOUND);
        response.setContentType("text/plain;charset=UTF-8");
        response.setContentLength(page.length);
        response.getOutputStream().write(page);
    }
}
