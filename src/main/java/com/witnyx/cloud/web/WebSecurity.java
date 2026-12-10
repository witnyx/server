package com.witnyx.cloud.web;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.logout.CookieClearingLogoutHandler;
import org.springframework.security.web.authentication.logout.HttpStatusReturningLogoutSuccessHandler;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.firewall.FirewalledRequest;
import org.springframework.security.web.firewall.HttpFirewall;
import org.springframework.security.web.firewall.StrictHttpFirewall;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.security.web.savedrequest.NullRequestCache;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.time.Clock;
import java.util.List;
import java.util.function.Supplier;

import static com.witnyx.cloud.web.ApiErrorCode.NOT_FOUND;

/**
 * The four security filter chains, matched in this order (plan C5A, ruling 4):
 * <ol>
 *   <li>{@link #uploadChain}: {@code /api/v1/deploys}, every method;</li>
 *   <li>{@link #ackChain}: {@code /ack} and everything under it;</li>
 *   <li>{@link #healthChain}: {@code /actuator/health} and everything under it;</li>
 *   <li>{@link #webChain}: everything else.</li>
 * </ol>
 * The first three permit everything and add nothing: no session, no CSRF check, no request cache, no security
 * context and no headers, so the upload contract's answers and the acknowledge pages stay exactly as plans C2 and
 * C3 made them. {@code DeployController} keeps its own key check and {@code AckPages} its own headers. In the demo
 * only, a chain of the demo's own ({@code DemoWebConfig}) comes before all four and matches {@code /demo/**} only
 * (plan M9c, ruling M9c-4).
 *
 * <p>The web chain serves the web app and its API. While {@code witnyx.web.enabled} is false, or a web setting
 * fails its check (plan C5B1, ruling 12), it answers {@code 404} for everything. While it is on, {@code /api/v1/**}
 * needs a signed-in session ({@code 401} JSON without one, never a redirect), every change needs the CSRF token, the
 * web app's files and the legal pages' redirects ({@link LegalPages}) are open to everyone, and anything else is
 * {@code 404}. {@link SignIn} adds the sign-in addresses and checks each signed-in request. Its answers carry Spring
 * Security's headers plus the content security policy and the referrer policy of ruling 6, except
 * {@code Strict-Transport-Security}: the TLS proxy sets that on every answer, so there is one source of it (plan
 * C5B1, amendment A17).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class WebSecurity {

    /** The session cookie (ruling 5); application.yml sets its attributes under {@code server.servlet.session}. */
    public static final String SESSION_COOKIE = "__Host-witnyx";

    /** The CSRF cookie (ruling 5), readable by the page. */
    public static final String CSRF_COOKIE = "__Host-XSRF-TOKEN";

    /** The header that carries the CSRF cookie's value back on every change. */
    public static final String CSRF_HEADER = "X-XSRF-TOKEN";

    /** The form field that carries it instead, in the one form the web app posts: the export (ruling 17). */
    public static final String CSRF_FIELD = "_csrf";

    /**
     * Ruling 6. Scripts come only from this origin. Inline styles are allowed because Radix's dialog writes a
     * {@code <style>} element to lock scrolling; styles cannot run code.
     */
    public static final String CONTENT_SECURITY_POLICY = "default-src 'self'; script-src 'self'; "
            + "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; "
            + "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

    /**
     * What the web app's files are: its page, its hashed files, its own routes ({@link WebAppRoutes}) and any other
     * file at the top level, such as an icon. They hold no data. Nothing else is served outside {@code /api/v1}.
     */
    private static final String[] WEB_APP_FILES = {"/", "/index.html", "/assets/**", "/services/**", "/findings/**",
            "/{file:[A-Za-z0-9_-]+\\.[A-Za-z0-9]+}"};

    /**
     * The web app's two pages of a sign-up (plan M7), open to everyone only while sign-up is on: the form, and the
     * first steps after it.
     */
    private static final String[] SIGN_UP_PAGES = {"/signup", "/welcome"};

    /** The legal pages' three addresses (plan C5B2, ruling 12): redirects to the website, open to everyone. */
    private static final String[] LEGAL_PAGES = LegalPages.PATHS.toArray(String[]::new);

    private static final Logger log = LoggerFactory.getLogger(WebSecurity.class);

    /** Whether the web is on: enabled, with every setting passing its check. */
    private final boolean on;
    private final ApiErrors errors;

    /** Decides once, at start-up, whether the web is on ({@link #webIsOn}). */
    public WebSecurity(WebProperties properties, ApiErrors errors) {
        this.on = webIsOn(properties);
        this.errors = errors;
    }

    /**
     * True when {@code witnyx.web.enabled} is true and every web setting passes {@link WebProperties#check()}.
     * A setting that fails turns the web off, not the service (plan C5B1, ruling 12): one error line gives the
     * check's message, which names the setting and never its value, and the web chain then answers as if the web
     * were off. Uploads, acknowledgements, health and the jobs are not affected, and health stays up. A value that
     * cannot be bound at all, such as a malformed address or {@code enabled: ture}, still stops the service: binding
     * fails before this runs.
     */
    static boolean webIsOn(WebProperties properties) {
        if (!properties.enabled()) {
            return false;
        }
        try {
            properties.check();
            return true;
        } catch (IllegalStateException refused) {
            log.error("web: {}; the web stays off until the setting is corrected and the service restarted",
                    refused.getMessage());
            return false;
        }
    }

    /** The upload contract (plan C2): permitted at this layer, where {@code DeployController} checks the API key. */
    @Bean
    @Order(1)
    SecurityFilterChain uploadChain(HttpSecurity http) {
        return open(http, ApiErrors.UPLOAD_PATH);
    }

    /** Acknowledge links (plan C3): the token in the link is the capability, so there is no CSRF token. */
    @Bean
    @Order(2)
    SecurityFilterChain ackChain(HttpSecurity http) {
        return open(http, "/ack", "/ack/**");
    }

    /** The health check and its probes, for the host and the owner, signed out. */
    @Bean
    @Order(3)
    SecurityFilterChain healthChain(HttpSecurity http) {
        return open(http, "/actuator/health", "/actuator/health/**");
    }

    /** Everything else: the web app and its API, or {@code 404} while the web is off. */
    @Bean
    @Order(4)
    SecurityFilterChain webChain(HttpSecurity http, SignIn signIn, SignUpSwitch signUp, Clock clock) {
        http.headers(headers -> headers
                        .contentSecurityPolicy(policy -> policy.policyDirectives(CONTENT_SECURITY_POLICY))
                        .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.SAME_ORIGIN))
                        .httpStrictTransportSecurity(hsts -> hsts.disable()))
                .requestCache(cache -> cache.requestCache(new NullRequestCache()))
                .addFilterBefore(new BootErrorsAsJson(errors), AuthorizationFilter.class);
        return on ? webOn(http, signIn, signUp.on() ? new SignUpCheck(clock) : null) : webOff(http);
    }

    /**
     * The body gate ({@link BodyGateFilter}, plan C5B1, rulings R2 and R22): before every other filter that does any
     * work, for requests only. While the {@code demo} profile is active, it also lets the demo's provider take its two
     * forms (plan M9c, ruling M9c-4). This file is one of the four outside the demo's package that may name the
     * profile (ruling M9c-1), and it names it only here.
     */
    @Bean
    FilterRegistrationBean<BodyGateFilter> bodyGateFilter(JsonMapper json, Clock clock, WebProperties web,
                                                          Environment environment) {
        FilterRegistrationBean<BodyGateFilter> registration = new FilterRegistrationBean<>(new BodyGateFilter(json,
                clock, web.exportsEnabled(), environment.matchesProfiles("demo")));
        registration.setOrder(BodyGateFilter.ORDER);
        registration.setDispatcherTypes(DispatcherType.REQUEST);
        return registration;
    }

    /**
     * Spring Security's firewall (amendment A1), which checks every request before a chain is chosen: an address
     * that is not normalised, or holds a percent sign or a semicolon, is refused with {@code 400}. Any method
     * passes: the acknowledge chain answers every other method with its {@code 405} page, the upload chain leaves
     * methods to Spring MVC, and the web chain refuses what it does not permit.
     *
     * <p>A percent sign, that is any encoded character, passes under {@code /ack} only, where a mangled link gets
     * the link's own {@code 404} page (plan C3). Everywhere else the addresses are fixed words, ids, key prefixes
     * and hashed file names, which never need one. Refusing it means that an address reads the same as text and as
     * Spring MVC and the chains' rules decode it: {@code /%61pi/v1/services} never passes as something other than
     * the API (plan C5A, R1).
     */
    @Bean
    HttpFirewall httpFirewall() {
        return new AckLenientFirewall();
    }

    /**
     * The web on: the session, the sign-in, the CSRF check, signing out, and who may reach what. An include dispatch
     * passes like an error dispatch: when an answer fails after it has begun (an export, plan C5A amendment A14),
     * Tomcat includes Spring Boot's error page before it ends the connection, and refusing that include would only
     * log two stack traces. Nothing in the application includes anything else.
     */
    private SecurityFilterChain webOn(HttpSecurity http, SignIn signIn, @Nullable SignUpCheck signUp) {
        CookieCsrfTokenRepository tokens = CookieCsrfTokenRepository.withHttpOnlyFalse();
        tokens.setCookieName(CSRF_COOKIE);
        tokens.setHeaderName(CSRF_HEADER);
        tokens.setParameterName(CSRF_FIELD);
        tokens.setCookieCustomizer(cookie -> cookie.secure(true).sameSite("Lax").path("/"));
        SecurityContextRepository contexts = new DelegatingSecurityContextRepository(
                new RequestAttributeSecurityContextRepository(), new HttpSessionSecurityContextRepository());
        signIn.csrfTokens(tokens);
        signIn.configure(http, contexts);
        return http
                .securityContext(context -> context.securityContextRepository(contexts))
                .csrf(csrf -> csrf.csrfTokenRepository(tokens).csrfTokenRequestHandler(new CookieTokenHandler()))
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .addLogoutHandler(new CookieClearingLogoutHandler(expiredSessionCookie()))
                        .logoutSuccessHandler(new HttpStatusReturningLogoutSuccessHandler(HttpStatus.NO_CONTENT)))
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(errors)
                        .accessDeniedHandler(errors))
                .authorizeHttpRequests(requests -> {
                    requests.dispatcherTypeMatchers(DispatcherType.ERROR, DispatcherType.INCLUDE).permitAll();
                    if (signUp != null) {
                        requests.requestMatchers(SignUpController.PATH).access(signUp);
                    }
                    requests.requestMatchers(HttpMethod.GET, InstanceController.PATH).permitAll();
                    requests.requestMatchers("/api/v1/**").access(signIn.sessionCheck())
                            .requestMatchers(HttpMethod.GET, WEB_APP_FILES).permitAll()
                            .requestMatchers(HttpMethod.HEAD, WEB_APP_FILES).permitAll()
                            .requestMatchers(HttpMethod.GET, LEGAL_PAGES).permitAll()
                            .requestMatchers(HttpMethod.HEAD, LEGAL_PAGES).permitAll();
                    if (signUp != null) {
                        requests.requestMatchers(HttpMethod.GET, SIGN_UP_PAGES).permitAll()
                                .requestMatchers(HttpMethod.HEAD, SIGN_UP_PAGES).permitAll();
                    }
                    requests.anyRequest().denyAll();
                })
                .build();
    }

    /**
     * The web off (ruling 7), or turned off by a setting that failed its check (plan C5B1, ruling 12): {@code 404}
     * for every request, with no session, no CSRF cookie and no sign-in or sign-out address. Error dispatches still
     * pass, so the other chains' requests that Spring MVC or Tomcat refuses keep Spring Boot's own error answer.
     */
    private SecurityFilterChain webOff(HttpSecurity http) {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint((request, response, e) -> errors.write(response, NOT_FOUND))
                        .accessDeniedHandler((request, response, e) -> errors.write(response, NOT_FOUND)))
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .anyRequest().denyAll())
                .build();
    }

    /** A chain that permits everything and adds nothing. */
    private static SecurityFilterChain open(HttpSecurity http, String... paths) {
        return http
                .securityMatcher(paths)
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .anyRequest().permitAll())
                .csrf(AbstractHttpConfigurer::disable)
                .headers(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .securityContext(AbstractHttpConfigurer::disable)
                .sessionManagement(AbstractHttpConfigurer::disable)
                .anonymous(AbstractHttpConfigurer::disable)
                .servletApi(AbstractHttpConfigurer::disable)
                .exceptionHandling(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .build();
    }

    /**
     * Clears the session cookie at sign-out. A browser ignores a {@code __Host-} cookie without {@code Secure} and
     * {@code Path=/}, so the clearing cookie carries the same attributes as the session cookie.
     */
    private static Cookie expiredSessionCookie() {
        Cookie cookie = new Cookie(SESSION_COOKIE, "");
        cookie.setPath("/");
        cookie.setMaxAge(0);
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        cookie.setAttribute("SameSite", "Lax");
        return cookie;
    }

    /**
     * The CSRF token as the page sends it (amendment A6): the cookie's own value, in the {@code X-XSRF-TOKEN} header
     * or, in the export form only, the {@code _csrf} form field. It is not masked per answer (Spring's default against
     * BREACH), because the server never writes the token into a body, only into its cookie. Spring writes the cookie
     * only when something reads the token, so this handler reads it on every request but two kinds: any answer to a
     * browser without the cookie sets it, and the page has it before its first change. The exceptions are a hashed
     * file under {@code /assets/}, whose answer a shared cache may keep for a year: it never carries a cookie; and an
     * address under {@code /legal/}, where the legal pages' redirects lead away from the web app ({@link LegalPages};
     * plan C5B2, ruling 12 and amendment A12), so they start nothing: no session and no cookie; and
     * {@code /api/v1/instance} ({@link InstanceController}; plan M9b, ruling M9b-5), which anyone may read and
     * which sets no cookie.
     *
     * <p>The field is read only from the export form's submission ({@link ExportsController}) of a signed-in person:
     * a {@code POST} to {@code /api/v1/exports} with the form's content type,
     * {@code application/x-www-form-urlencoded}, whose security context holds a {@link WebUser}. That context comes
     * from the session, not the body: Spring Security loads it before the CSRF check. Everywhere else only the header
     * counts, and no parameter is read (plan C5B1, rulings R2 and R22). Spring's own handler looks for the field
     * whenever the header is missing, and reading a parameter makes Tomcat read the request's body first: a form body
     * into the heap, and a multipart body into the temporary folder, before any limit, for a request that is then
     * refused. A request held in that read also keeps its parked thread on the heap, so a crowd of anonymous slow
     * forms would run the heap out; such a form is refused {@code 403} at once, unread.
     */
    private static final class CookieTokenHandler extends CsrfTokenRequestAttributeHandler {

        @Override
        public void handle(HttpServletRequest request, HttpServletResponse response, Supplier<CsrfToken> token) {
            super.handle(request, response, token);
            String path = ApiErrors.path(request);
            if (!path.startsWith("/assets/") && !path.startsWith("/legal/") && !path.equals(InstanceController.PATH)) {
                token.get();
            }
        }

        @Override
        public @Nullable String resolveCsrfTokenValue(HttpServletRequest request, CsrfToken token) {
            String header = request.getHeader(token.getHeaderName());
            if (header != null || !exportForm(request) || !signedIn()) {
                return header;
            }
            return request.getParameter(token.getParameterName());
        }

        /** True when the security context, loaded from the session before this check, holds a signed-in person. */
        private static boolean signedIn() {
            Authentication authentication =
                    SecurityContextHolder.getContextHolderStrategy().getContext().getAuthentication();
            return authentication != null && authentication.getPrincipal() instanceof WebUser;
        }

        /** True for the export form's submission: {@code POST /api/v1/exports} with a form body. */
        private static boolean exportForm(HttpServletRequest request) {
            if (!HttpMethod.POST.matches(request.getMethod()) || !ExportsController.PATH.equals(ApiErrors.path(request))
                    || request.getContentType() == null) {
                return false;
            }
            try {
                return MediaType.APPLICATION_FORM_URLENCODED.equalsTypeAndSubtype(
                        MediaType.parseMediaType(request.getContentType()));
            } catch (InvalidMediaTypeException malformed) {
                return false;
            }
        }
    }

    /**
     * {@link StrictHttpFirewall} for every method. Outside {@code /ack} it also refuses any percent sign in the
     * address; under {@code /ack} it allows an encoded percent sign. It reads the raw address, so only an address
     * written plainly under {@code /ack} gets the lenient one: {@code /%61ck/x} gets the strict one, which refuses it.
     *
     * <p>Neither checks header names or values. Tomcat already refuses the C0 control bytes in a header, and reads
     * the bytes 0x80 to 0x9F as the C1 control characters, which the firewall would refuse only when code reads the
     * header: the upload would answer {@code 500} for a key holding one, and an acknowledge link an empty
     * {@code 400}, where plans C2 and C3 answer {@code 401} and the link's page (ruling 4).
     */
    private static final class AckLenientFirewall implements HttpFirewall {

        private final StrictHttpFirewall strict = new StrictHttpFirewall();
        private final StrictHttpFirewall ack = new StrictHttpFirewall();

        AckLenientFirewall() {
            strict.setUnsafeAllowAnyHttpMethod(true);
            strict.getEncodedUrlBlocklist().add("%");
            ack.setUnsafeAllowAnyHttpMethod(true);
            ack.setAllowUrlEncodedPercent(true);
            for (StrictHttpFirewall firewall : List.of(strict, ack)) {
                firewall.setAllowedHeaderNames(name -> true);
                firewall.setAllowedHeaderValues(value -> true);
            }
        }

        @Override
        public FirewalledRequest getFirewalledRequest(HttpServletRequest request) {
            String uri = request.getRequestURI();
            boolean underAck = uri.equals("/ack") || uri.startsWith("/ack/");
            return (underAck ? ack : strict).getFirewalledRequest(request);
        }

        @Override
        public HttpServletResponse getFirewalledResponse(HttpServletResponse response) {
            return strict.getFirewalledResponse(response);
        }
    }

    /**
     * Hands an error dispatch for an address under {@code /api/v1} to {@link ApiErrors#answerErrorDispatch}, so
     * Spring Boot's error answer never shows there (ruling 12).
     */
    private static final class BootErrorsAsJson implements Filter {

        private final ApiErrors errors;

        BootErrorsAsJson(ApiErrors errors) {
            this.errors = errors;
        }

        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            if (!errors.answerErrorDispatch((HttpServletRequest) request, (HttpServletResponse) response)) {
                chain.doFilter(request, response);
            }
        }
    }
}
