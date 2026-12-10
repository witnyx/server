package com.witnyx.cloud.web;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;

/**
 * The per-address limit on the sign-in (plan C5B1, ruling 6 and amendments A2, A7 and A29), the first filter that
 * does any work. Every request to the sign-in's start, {@code /oauth2/authorization/**}, or its callback,
 * {@code /login/oauth2/code/**}, counts against the client's address in {@link ClientLimits}, whatever its method.
 * Past {@code witnyx.limits.sign-ins-per-minute}, the answer is {@code 429} with {@code Retry-After} and a short
 * fixed page in plain text, and nothing else runs: no session is created and the provider is not called.
 *
 * <p>The address is matched as {@link ApiErrors#path} decodes it, as Spring MVC and Spring Security see it, with any
 * path parameters (from a semicolon to the next slash) left out, so {@code /oauth2/%61uthorization/oidc} and
 * {@code /oauth2/authorization/oidc;x} count too. Spring Security's firewall refuses those later, after they counted.
 *
 * <p>It also notices forwarded headers that Tomcat did not believe (amendment A2). Tomcat's remote-IP valve takes
 * {@code X-Forwarded-For} away when the proxy's address sent it; a request that still carries it came from an
 * address that is not trusted, which means that {@code WITNYX_PROXY_ADDRESS} is not the proxy's address and every
 * client counts as the proxy. One fixed warning line says so, at most once an hour, with no value from the request.
 *
 * <p>The refusals are logged at most once a minute, with their count (amendment A29); never an address.
 */
final class ClientLimitFilter implements Filter {

    /** Before the session cap's filter (-101) and Spring Security's (-100), amendment A15. */
    static final int ORDER = SecurityFilterProperties.DEFAULT_FILTER_ORDER - 2;

    /** The page that answers a sign-in request past the limit. */
    static final String TOO_MANY_PAGE = "Too many sign-in requests from your address. Please try again in a minute.\n";

    /** The warning about forwarded headers from an address that is not trusted: fixed text. */
    static final String UNTRUSTED_FORWARDING = "web: forwarded headers arrived from an address that is not trusted; "
            + "check WITNYX_PROXY_ADDRESS";

    /** The shortest time between two lines about refusals. */
    static final Duration REFUSAL_LOG_INTERVAL = Duration.ofMinutes(1);

    /** The shortest time between two warnings about forwarded headers. */
    static final Duration FORWARDING_LOG_INTERVAL = Duration.ofHours(1);

    /** The sign-in's start and callback, each with everything under it. */
    private static final List<String> SIGN_IN_PATHS = List.of("/oauth2/authorization", "/login/oauth2/code");

    private static final Pattern PATH_PARAMETERS = Pattern.compile(";[^/]*");

    private static final Logger log = LoggerFactory.getLogger(ClientLimitFilter.class);

    private final ClientLimits limits;
    private final LogPacer refusals;
    private final LogPacer untrustedForwarding;

    /**
     * @param limits the per-address counts
     * @param clock  the injected clock, which spaces the log lines
     */
    ClientLimitFilter(ClientLimits limits, Clock clock) {
        this.limits = limits;
        this.refusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
        this.untrustedForwarding = new LogPacer(clock, FORWARDING_LOG_INTERVAL);
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest http = (HttpServletRequest) request;
        if (http.getHeader("X-Forwarded-For") != null && untrustedForwarding.tick() > 0) {
            log.warn(UNTRUSTED_FORWARDING);
        }
        String address = http.getRemoteAddr();
        if (isSignIn(ApiErrors.path(http)) && !limits.tryStartSignIn(address)) {
            long refused = refusals.tick();
            if (refused > 0) {
                log.warn("web: sign-in requests refused 429 from addresses over witnyx.limits.sign-ins-per-minute "
                        + "({}) since the last such line: {}", limits.signInsPerMinute(), refused);
            }
            writeTooMany((HttpServletResponse) response, limits.retryAfter(ClientLimits.Limit.SIGN_INS, address));
            return;
        }
        chain.doFilter(request, response);
    }

    /** True for the sign-in's start and callback, and every address under them, given a decoded address. */
    static boolean isSignIn(String path) {
        String bare = PATH_PARAMETERS.matcher(path).replaceAll("");
        for (String signIn : SIGN_IN_PATHS) {
            if (bare.equals(signIn) || bare.startsWith(signIn + "/")) {
                return true;
            }
        }
        return false;
    }

    private static void writeTooMany(HttpServletResponse response, Duration retryAfter) throws IOException {
        byte[] page = TOO_MANY_PAGE.getBytes(StandardCharsets.UTF_8);
        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        response.setContentType("text/plain;charset=UTF-8");
        response.setHeader(HttpHeaders.CACHE_CONTROL, CacheControl.noStore().getHeaderValue());
        response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(retryAfter.toSeconds()));
        response.setContentLength(page.length);
        response.getOutputStream().write(page);
    }

    /** The filter's place: before the session cap's filter and Spring Security's, for requests only. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    static class Registration {

        @Bean
        FilterRegistrationBean<ClientLimitFilter> clientLimitFilter(ClientLimits limits, Clock clock) {
            FilterRegistrationBean<ClientLimitFilter> registration =
                    new FilterRegistrationBean<>(new ClientLimitFilter(limits, clock));
            registration.setOrder(ORDER);
            registration.setDispatcherTypes(DispatcherType.REQUEST);
            return registration;
        }
    }
}
