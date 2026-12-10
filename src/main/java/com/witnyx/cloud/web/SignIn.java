package com.witnyx.cloud.web;

import com.witnyx.cloud.tenant.IdentityDirectory;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.apache.catalina.session.TooManyActiveSessionsException;
import org.apache.tomcat.util.http.InvalidParameterException;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpHeaders;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * The sign-in through the OIDC provider and the rules of a signed-in session (plan C5A, rulings 8 to 10, amendments
 * A3 to A5, A7, A22, A24, A31 and A36; plan C5B1, rulings 8 to 11, amendments A5, A6 and A13, and rulings R4 and
 * R5).
 * <ul>
 *   <li>The browser starts at {@code /oauth2/authorization/oidc}, which sends it to the provider: authorization
 *       code with PKCE (S256) and a nonce, scopes {@code openid email}, and the redirect address built from
 *       {@code base-url}. The session that holds the sign-in's state lives at most 3 minutes without a request, and
 *       at most {@code witnyx.limits.pending-sign-ins} such sessions exist at once, at most 10 for one client
 *       address, each holding its place for 3 minutes at most ({@link PendingSignIns}).</li>
 *   <li>The provider sends it back to {@code /login/oauth2/code/oidc} with the code in the query. Spring Security
 *       exchanges the code with {@code client_secret_basic}, checks the ID token (RS256 signature, issuer,
 *       audience, expiry, nonce) and, when a UserInfo address is set, reads UserInfo and checks its subject. Every
 *       call to the provider has the timeouts of {@link ProviderClients}.</li>
 *   <li>{@link LoginLinks} finds the person: by the account, or by an email address the provider says is verified.
 *       No one found is "not invited". A database failure there fails the sign-in. While sign-up is on
 *       ({@link SignUpSwitch}, plan M7), a verified address that no link and no invitation knows is offered a
 *       workspace instead: the session, with a new id, holds a {@link PendingSignUp} and its place among the pending
 *       sign-ins, and the browser goes to {@code /signup}.</li>
 *   <li>A signed-in session then holds only a {@link WebAuthentication}: the person, the tenant, the time and when
 *       the person's link was made. No token is kept ({@link NoAuthorizedClients}). The browser goes to {@code /},
 *       or to {@code /?signin=not-invited} or {@code /?signin=failed}. A failed sign-in leaves a session that was
 *       signed in before it signed in, or that holds a pending sign-up, and ends any other.</li>
 *   <li>Every API request checks the session, in the rule that lets it reach the API ({@link SessionCheck}).</li>
 * </ul>
 * No log line names the person, the email address or the subject.
 */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class SignIn {

    /** The client registration's id: the last segment of both sign-in addresses. */
    public static final String REGISTRATION_ID = "oidc";

    /** Where a sign-in starts. */
    public static final String START = "/oauth2/authorization/" + REGISTRATION_ID;

    /** The error code of a sign-in whose account belongs to no invited person (amendment A5). */
    public static final String NOT_INVITED = "not_invited";

    /** Where the browser goes after a sign-in. */
    static final String SIGNED_IN = "/";
    /** Where it goes when the person is not invited. */
    static final String REFUSED = "/?signin=not-invited";
    /** Where it goes after any other failure. */
    static final String FAILED = "/?signin=failed";
    /** Where it goes when a sign-up is offered (plan M7). */
    static final String SIGN_UP = "/signup";

    /**
     * How long a session started for a sign-in lives without a request, in seconds: 3 minutes (plan C5B1, amendment
     * A6; 10 minutes in plan C5A).
     */
    static final int SIGN_IN_SECONDS = 180;

    /** Error codes of OAuth 2.0, OIDC and Spring Security, fixed words that a failure's log line may name. */
    private static final Set<String> KNOWN_ERRORS = Set.of("invalid_request", "unauthorized_client", "access_denied",
            "unsupported_response_type", "invalid_scope", "server_error", "temporarily_unavailable",
            "invalid_client", "invalid_grant", "unsupported_grant_type", "invalid_token", "insufficient_scope",
            "login_required", "consent_required", "interaction_required", "invalid_id_token", "invalid_nonce",
            "invalid_state_parameter", "authorization_request_not_found", "client_registration_not_found",
            "invalid_redirect_uri_parameter", "invalid_token_response", "invalid_user_info_response",
            "missing_user_info_uri", "missing_user_name_attribute");

    private static final Logger log = LoggerFactory.getLogger(SignIn.class);

    private final WebProperties properties;
    private final LoginLinks links;
    private final NoAuthorizedClients clients;
    private final OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenResponses;
    private final OAuth2UserService<OidcUserRequest, OidcUser> providerUsers;
    private final PendingSignIns pending;
    private final SignedInSessions signedIn;
    private final Clock clock;
    private final SessionCheck sessionCheck;
    private final SignUpSwitch signUp;
    private volatile @Nullable CsrfTokenRepository csrfTokens;

    /**
     * @param tokenResponses the token request, with the timeouts ({@link ProviderClients#tokenResponses()})
     * @param providerUsers  the provider's user and UserInfo, with the timeouts
     *                       ({@link ProviderClients#providerUsers()})
     * @param pending        the sessions of sign-ins started and not yet finished
     * @param signedIn       the signed-in sessions of each person, at most {@code sessions-per-person} (scan F5)
     * @param signUp         whether a sign-up is offered to an account no one knows (plan M7)
     */
    public SignIn(WebProperties properties, LoginLinks links, NoAuthorizedClients clients,
                  OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenResponses,
                  OAuth2UserService<OidcUserRequest, OidcUser> providerUsers, PendingSignIns pending,
                  SignedInSessions signedIn, Clock clock, SignUpSwitch signUp) {
        this.properties = properties;
        this.links = links;
        this.clients = clients;
        this.tokenResponses = tokenResponses;
        this.providerUsers = providerUsers;
        this.pending = pending;
        this.signedIn = signedIn;
        this.clock = clock;
        this.sessionCheck = new SessionCheck(links, clock);
        this.signUp = signUp;
    }

    /**
     * Registers {@code session}, just signed in as {@code user} by a sign-up (plan M7), as one of the person's
     * signed-in sessions, as {@link Succeeded} does for a sign-in (scan F5).
     */
    void signedIn(WebUser user, HttpSession session) {
        signedIn.signedIn(user.identity(), session);
    }

    /** Gives the sign-in the chain's CSRF token repository, which a sign-in and a sign-up renew the token in. */
    void csrfTokens(CsrfTokenRepository tokens) {
        this.csrfTokens = tokens;
    }

    /**
     * Renews the CSRF token as a sign-in does ({@code CsrfAuthenticationStrategy}): the sign-up's own sign-in (plan
     * M7) calls it, so the token the pending session had does not outlive it.
     */
    void renewCsrf(HttpServletRequest request, HttpServletResponse response) {
        CsrfTokenRepository tokens = csrfTokens;
        if (tokens != null) {
            new CsrfAuthenticationStrategy(tokens).onAuthentication(null, request, response);
        }
    }

    /**
     * Adds the sign-in to the web chain. Called only while the web is on, so the client registration exists only
     * then (ruling 7). Spring Security takes the ID token's decoder factory from the context:
     * {@link ProviderClients#idTokenDecoders()}.
     *
     * @param contexts the chain's security context repository, where a sign-in's {@link WebAuthentication} is saved
     */
    void configure(HttpSecurity http, SecurityContextRepository contexts) {
        InMemoryClientRegistrationRepository registrations =
                new InMemoryClientRegistrationRepository(registration(properties));
        ShortSessions requests = new ShortSessions(pending);
        http.oauth2Login(login -> login
                .clientRegistrationRepository(registrations)
                .authorizedClientRepository(clients)
                .authorizationEndpoint(endpoint -> endpoint
                        .authorizationRequestResolver(new StartOnly(registrations))
                        .authorizationRequestRepository(requests))
                .tokenEndpoint(token -> token.accessTokenResponseClient(tokenResponses))
                .userInfoEndpoint(userInfo -> userInfo.oidcUserService(
                        new Linking(providerUsers, links, clock, signUp.on())))
                .successHandler(new Succeeded(contexts, pending, signedIn, clock))
                .failureHandler(new Failed(contexts, requests, pending, csrfTokens))
                .withObjectPostProcessor(new StartFailuresPassOn()));
    }

    /**
     * The rule of {@code /api/v1/**} (amendment A5): a signed-in session that may still be used. An authentication
     * of the provider's, before {@link Succeeded} replaces it, does not pass.
     */
    SessionCheck sessionCheck() {
        return sessionCheck;
    }

    /**
     * The client registration, built from the settings with no discovery (ruling 7): the provider's endpoints as
     * set, the issuer that every ID token must name, the redirect address from {@code base-url}, scopes
     * {@code openid email} (the name comes from {@code identities}), {@code client_secret_basic}, and PKCE.
     * UserInfo is read only when its address is set (amendment A7).
     */
    static ClientRegistration registration(WebProperties properties) {
        WebProperties.Oidc oidc = properties.oidc();
        ClientRegistration.Builder registration = ClientRegistration.withRegistrationId(REGISTRATION_ID)
                .clientName("OIDC")
                .clientId(oidc.clientId())
                .clientSecret(oidc.clientSecret())
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(properties.redirectUri())
                .scope("openid", "email")
                .authorizationUri(oidc.authorizationUri().toString())
                .tokenUri(oidc.tokenUri().toString())
                .jwkSetUri(oidc.jwkSetUri().toString())
                .issuerUri(oidc.issuer())
                .userNameAttributeName(IdTokenClaimNames.SUB)
                .clientSettings(ClientRegistration.ClientSettings.builder().requireProofKey(true).build());
        if (oidc.userInfoUri() != null) {
            registration.userInfoUri(oidc.userInfoUri().toString());
        }
        return registration.build();
    }

    /**
     * Spring Security's own resolver, for {@link #START} only (ruling 4). Any other address under
     * {@code /oauth2/authorization/} resolves to nothing, so it goes on to the web chain's last rule and answers
     * {@code 404} like any other address. Spring's resolver would refuse an unknown registration id with an
     * exception, which its filter logs at WARN with the id and a stack trace before it answers {@code 500}.
     */
    static final class StartOnly implements OAuth2AuthorizationRequestResolver {

        private final DefaultOAuth2AuthorizationRequestResolver resolver;

        StartOnly(ClientRegistrationRepository registrations) {
            this.resolver = new DefaultOAuth2AuthorizationRequestResolver(registrations,
                    OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
        }

        @Override
        public @Nullable OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
            return START.equals(ApiErrors.path(request)) ? resolver.resolve(request) : null;
        }

        @Override
        public @Nullable OAuth2AuthorizationRequest resolve(HttpServletRequest request, String clientRegistrationId) {
            return START.equals(ApiErrors.path(request)) && REGISTRATION_ID.equals(clientRegistrationId)
                    ? resolver.resolve(request, clientRegistrationId) : null;
        }
    }

    /**
     * Answers the sign-in's start's failures, where Spring Security's own handler would log the failure's message,
     * which may quote the request, with a stack trace, and answer {@code 500} (plan C5B1, ruling 5, amendments A5 and
     * A6, and ruling R5). Spring's redirect filter wraps each failure of the start in its own exception:
     * <ul>
     *   <li>at the cap of pending sign-ins, {@link ShortSessions} refused before any session exists: this answers
     *       {@code 503} with the session cap's page, and {@link PendingSignIns} has written the warning line;</li>
     *   <li>at Tomcat's cap on sessions, Tomcat refused the new session that would hold the sign-in's state: the
     *       failure goes on, and {@link SessionCapFilter} answers {@code 503};</li>
     *   <li>a parameter that Tomcat cannot decode: Tomcat's own exception goes on bare, so Tomcat answers {@code 400}
     *       and logs it only at debug level. Wrapped, it would reach Tomcat's error line with a stack trace, quoting
     *       the parameter's name and value, and an encoded newline in it would let a stranger write lines of their
     *       own into the log;</li>
     *   <li>anything else: one fixed error line naming the class of the failure's cause, never its message, then
     *       {@code 500}.</li>
     * </ul>
     */
    static final class StartFailuresPassOn implements ObjectPostProcessor<OAuth2AuthorizationRequestRedirectFilter> {

        /** How many causes deep a failure is searched for Tomcat's refusal at its cap. */
        private static final int MAX_CAUSES = 16;

        @Override
        public <O extends OAuth2AuthorizationRequestRedirectFilter> O postProcess(O filter) {
            filter.setAuthenticationFailureHandler(StartFailuresPassOn::answer);
            return filter;
        }

        private static void answer(HttpServletRequest request, HttpServletResponse response,
                                   AuthenticationException failure) throws IOException {
            Throwable cause = failure.getCause();
            if (cause instanceof PendingSignInsFull) {
                SessionCapFilter.writeBusyPage(response);
            } else if (atTomcatsCap(failure)) {
                throw failure;
            } else if (cause instanceof InvalidParameterException undecodable) {
                throw undecodable;
            } else {
                Throwable named = cause == null ? failure : cause;
                log.error("web sign-in: the start failed with {}", named.getClass().getName());
                if (!response.isCommitted()) {
                    response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
                }
            }
        }

        /** True when {@code failure}, or one of its causes, is Tomcat's refusal of a new session at its cap. */
        private static boolean atTomcatsCap(Throwable failure) {
            Throwable cause = failure;
            for (int depth = 0; cause != null && depth < MAX_CAUSES; depth++) {
                if (cause instanceof TooManyActiveSessionsException) {
                    return true;
                }
                cause = cause.getCause();
            }
            return false;
        }
    }

    /** A start refused at the cap of pending sign-ins (amendment A6), before any session or call to the provider. */
    static final class PendingSignInsFull extends RuntimeException {

        private static final long serialVersionUID = 1L;

        PendingSignInsFull() {
            super("the cap of pending sign-ins is reached", null, false, false);
        }
    }

    /**
     * The provider's user, read with the timeouts ({@link ProviderClients#providerUsers()}), then the link lookup
     * (amendment A5). An email address counts only when the provider says it is verified, in the ID token or, when
     * it is read, UserInfo. Any failure of the lookup other than its own refusal, such as the database being down,
     * fails the sign-in with {@code server_error} (plan C5B1, ruling 9): one fixed error line names the exception's
     * class, never its message, which may quote the request's values. With sign-up on (plan M7), an account that no
     * link and no invitation knows, with a verified address that an identity may hold, is offered a sign-up
     * ({@link SignUpOffered}) instead of being refused.
     */
    static final class Linking implements OAuth2UserService<OidcUserRequest, OidcUser> {

        private final OAuth2UserService<OidcUserRequest, OidcUser> provider;
        private final LoginLinks links;
        private final Clock clock;
        private final boolean signUpOn;

        Linking(OAuth2UserService<OidcUserRequest, OidcUser> provider, LoginLinks links, Clock clock,
                boolean signUpOn) {
            this.provider = provider;
            this.links = links;
            this.clock = clock;
            this.signUpOn = signUpOn;
        }

        @Override
        public OidcUser loadUser(OidcUserRequest request) {
            OidcUser user = provider.loadUser(request);
            String email = user.getEmail();
            boolean verified = Boolean.TRUE.equals(user.getEmailVerified());
            String issuer = request.getClientRegistration().getProviderDetails().getIssuerUri();
            LoginLinks.Lookup lookup;
            try {
                lookup = links.lookUp(issuer, user.getSubject(), verified ? email : null, clock.instant());
            } catch (IllegalArgumentException outOfRange) {
                throw new OAuth2AuthenticationException(new OAuth2Error("invalid_id_token"));
            } catch (RuntimeException failure) {
                log.error("web sign-in: the link lookup failed with {}", failure.getClass().getName());
                throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR));
            }
            if (lookup.user() == null && signUpOn && verified && !lookup.invitedMoreThanOnce()
                    && email != null && IdentityDirectory.isEmail(email)) {
                throw new SignUpOffered(new PendingSignUp(issuer, user.getSubject(), email, clock.instant()));
            }
            if (lookup.user() == null) {
                throw new NotInvited(email != null && !verified ? NotInvited.Reason.EMAIL_NOT_VERIFIED
                        : lookup.invitedMoreThanOnce() ? NotInvited.Reason.INVITED_MORE_THAN_ONCE
                        : NotInvited.Reason.NOT_INVITED);
            }
            return new Linked(user, lookup.user(), Objects.requireNonNull(lookup.linkedAt(), "linkedAt"));
        }
    }

    /** The provider's user with the person found for it, until {@link Succeeded} keeps only the person. */
    static final class Linked extends DefaultOidcUser {

        private static final long serialVersionUID = 2L;

        private final WebUser user;
        private final Instant linkedAt;

        Linked(OidcUser provider, WebUser user, Instant linkedAt) {
            super(provider.getAuthorities(), provider.getIdToken(), provider.getUserInfo(), IdTokenClaimNames.SUB);
            this.user = user;
            this.linkedAt = linkedAt;
        }

        WebUser user() {
            return user;
        }

        /** When the person's link was made, as the database keeps it. */
        Instant linkedAt() {
            return linkedAt;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Linked that && super.equals(that) && user.equals(that.user)
                    && linkedAt.equals(that.linkedAt);
        }

        @Override
        public int hashCode() {
            return 31 * (31 * super.hashCode() + user.hashCode()) + linkedAt.hashCode();
        }
    }

    /** No invited person has this account (amendment A5): error code {@code not_invited}, with a fixed reason. */
    static class NotInvited extends OAuth2AuthenticationException {

        private static final long serialVersionUID = 1L;

        /** Why, in the fixed words of the log line (amendment A22). */
        enum Reason {
            NOT_INVITED("not invited"),
            INVITED_MORE_THAN_ONCE("invited more than once"),
            EMAIL_NOT_VERIFIED("email not verified");

            private final String words;

            Reason(String words) {
                this.words = words;
            }

            String words() {
                return words;
            }
        }

        private final Reason reason;

        NotInvited(Reason reason) {
            super(new OAuth2Error(NOT_INVITED), reason.words());
            this.reason = reason;
        }

        Reason reason() {
            return reason;
        }
    }

    /**
     * No one has this account, its address is verified, and sign-up is on (plan M7): the sign-up is offered. It is a
     * {@link NotInvited}, so a session that was signed in before is answered exactly as for one not invited, and keeps
     * its person. The pending sign-up holds the address, so this exception is never logged or kept.
     */
    static final class SignUpOffered extends NotInvited {

        private static final long serialVersionUID = 1L;

        private final transient PendingSignUp pending;

        SignUpOffered(PendingSignUp pending) {
            super(Reason.NOT_INVITED);
            this.pending = pending;
        }

        PendingSignUp pending() {
            return pending;
        }
    }

    /**
     * After Spring Security has changed the session id and saved its own authentication: replaces it with a
     * {@link WebAuthentication}, raises the session's idle timeout to the configured 8 hours, gives back the place
     * the session held as a pending sign-in, registers it as one of the person's signed-in sessions (the oldest
     * beyond {@code sessions-per-person} end, scan F5), logs the identity id and sends the browser to {@code /}
     * (amendments A3 and A5; plan C5B1, amendment A6).
     */
    static final class Succeeded implements AuthenticationSuccessHandler {

        private final SecurityContextRepository contexts;
        private final PendingSignIns pending;
        private final SignedInSessions signedIn;
        private final Clock clock;
        private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();

        Succeeded(SecurityContextRepository contexts, PendingSignIns pending, SignedInSessions signedIn,
                  Clock clock) {
            this.contexts = contexts;
            this.pending = pending;
            this.signedIn = signedIn;
            this.clock = clock;
        }

        @Override
        public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                            Authentication authentication) {
            if (!(authentication.getPrincipal() instanceof Linked linked)) {
                log.warn("web sign-in failed: {}", authentication.getClass().getName());
                end(request, response, FAILED);
                return;
            }
            WebUser user = linked.user();
            SecurityContext context = holder.createEmptyContext();
            context.setAuthentication(new WebAuthentication(user, clock.instant(), linked.linkedAt()));
            holder.setContext(context);
            contexts.saveContext(context, request, response);
            HttpSession session = request.getSession(false);
            if (session != null) {
                session.setMaxInactiveInterval(request.getServletContext().getSessionTimeout() * 60);
                session.removeAttribute(PendingSignUp.ATTRIBUTE);
                pending.finished(session);
                signedIn.signedIn(user.identity(), session);
            }
            log.info("web sign-in identity={}", user.identity());
            redirect(request, response, SIGNED_IN);
        }
    }

    /**
     * Sends the browser to {@code /?signin=not-invited} for a person who is not invited and to
     * {@code /?signin=failed} for anything else. A session that was signed in before stays signed in, with only the
     * sign-in's pending state removed (R2): the callback address is a link that any site may send a browser to, and
     * a second tab's cancelled sign-in must not end the first tab's session; the same holds for a session that
     * holds a pending sign-up (plan M7). Any other session ends, as it holds nothing then. The log line has fixed
     * words only: the reason, or the exception's class and, when it is one of the known codes, its error code. The
     * provider's own error description is outside text and is never logged.
     */
    static final class Failed implements AuthenticationFailureHandler {

        private final SecurityContextRepository contexts;
        private final AuthorizationRequestRepository<OAuth2AuthorizationRequest> requests;
        private final PendingSignIns pending;
        private final @Nullable CsrfAuthenticationStrategy csrf;

        Failed(SecurityContextRepository contexts, AuthorizationRequestRepository<OAuth2AuthorizationRequest> requests,
               PendingSignIns pending) {
            this(contexts, requests, pending, null);
        }

        Failed(SecurityContextRepository contexts, AuthorizationRequestRepository<OAuth2AuthorizationRequest> requests,
               PendingSignIns pending, @Nullable CsrfTokenRepository tokens) {
            this.contexts = contexts;
            this.requests = requests;
            this.pending = pending;
            this.csrf = tokens == null ? null : new CsrfAuthenticationStrategy(tokens);
        }

        @Override
        public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                            AuthenticationException exception) {
            boolean signedIn = contexts.loadDeferredContext(request).get().getAuthentication()
                    instanceof WebAuthentication;
            if (exception instanceof SignUpOffered offer && !signedIn) {
                offer(request, response, offer.pending());
                return;
            }
            String target;
            if (exception instanceof NotInvited refusal) {
                log.info("web sign-in refused: {}", refusal.reason().words());
                target = REFUSED;
            } else {
                String code = exception instanceof OAuth2AuthenticationException oauth
                        && KNOWN_ERRORS.contains(oauth.getError().getErrorCode())
                        ? " (" + oauth.getError().getErrorCode() + ")" : "";
                log.warn("web sign-in failed: {}{}", exception.getClass().getName(), code);
                target = FAILED;
            }
            if (signedIn || PendingSignUp.of(request.getSession(false)) != null) {
                requests.removeAuthorizationRequest(request, response);
                redirect(request, response, target);
            } else {
                end(request, response, target);
            }
        }

        /**
         * Plan M7: the sign-in's state goes, the session gets a new id and a new CSRF token as at a sign-in, and
         * holds the pending sign-up for 15 minutes without a request, and its place among the pending sign-ins, now
         * until the sign-up's lifetime is over. The browser goes to {@code /signup}.
         */
        private void offer(HttpServletRequest request, HttpServletResponse response, PendingSignUp pendingSignUp) {
            requests.removeAuthorizationRequest(request, response);
            HttpSession session = request.getSession(false);
            if (session == null) {
                log.warn("web sign-in failed: the session of the sign-up is gone");
                redirect(request, response, FAILED);
                return;
            }
            try {
                request.changeSessionId();
                session.setAttribute(PendingSignUp.ATTRIBUTE, pendingSignUp);
                session.setMaxInactiveInterval(PendingSignUp.IDLE_SECONDS);
            } catch (IllegalStateException alreadyGone) {
                log.warn("web sign-in failed: the session of the sign-up is gone");
                redirect(request, response, FAILED);
                return;
            }
            pending.signUpOffered(session, pendingSignUp.offeredAt());
            if (csrf != null) {
                csrf.onAuthentication(null, request, response);
            }
            log.info("web sign-up offered");
            redirect(request, response, SIGN_UP);
        }
    }

    /**
     * Keeps a sign-in's state in the session, as Spring Security does. A start that needs a new session first takes
     * a place among the pending sign-ins (plan C5B1, amendment A6 and ruling R4): at the cap, or at its address's
     * limit, it is refused before the session exists. The new session holds the place and lives 3 minutes without a
     * request instead of 8 hours (amendment A3). The place is taken and held in a {@code try}/{@code finally}, so any
     * failure in between gives it back. A browser that already has a session keeps it as it is.
     */
    static final class ShortSessions implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {

        private final HttpSessionOAuth2AuthorizationRequestRepository sessions =
                new HttpSessionOAuth2AuthorizationRequestRepository();
        private final PendingSignIns pending;

        ShortSessions(PendingSignIns pending) {
            this.pending = pending;
        }

        @Override
        public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
            return sessions.loadAuthorizationRequest(request);
        }

        /**
         * @throws PendingSignInsFull when a new session is needed and the cap of pending sign-ins, or the client
         *                            address's limit, is reached
         */
        @Override
        public void saveAuthorizationRequest(OAuth2AuthorizationRequest authorizationRequest,
                                             HttpServletRequest request, HttpServletResponse response) {
            if (authorizationRequest == null || request.getSession(false) != null) {
                sessions.saveAuthorizationRequest(authorizationRequest, request, response);
                return;
            }
            PendingSignIns.Place place = pending.take(request.getRemoteAddr()).orElseThrow(PendingSignInsFull::new);
            boolean held = false;
            try {
                sessions.saveAuthorizationRequest(authorizationRequest, request, response);
                HttpSession session = request.getSession(false);
                if (session != null) {
                    session.setMaxInactiveInterval(SIGN_IN_SECONDS);
                    pending.hold(place, session);
                    held = true;
                }
            } finally {
                if (!held) {
                    pending.back(place);
                }
            }
        }

        @Override
        public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request,
                                                                     HttpServletResponse response) {
            return sessions.removeAuthorizationRequest(request, response);
        }
    }

    /**
     * Ends the session, if there is one, and sends the browser to {@code target}. A session that another request
     * invalidated a moment before is already gone (plan C5B1, ruling 11).
     */
    private static void end(HttpServletRequest request, HttpServletResponse response, String target) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            try {
                session.invalidate();
            } catch (IllegalStateException alreadyGone) {
                // invalidated between getSession and here: nothing is left to end
            }
        }
        redirect(request, response, target);
    }

    /**
     * {@code 302} to {@code target} on this application, as a relative address. Not {@code sendRedirect}: Spring
     * Boot's Tomcat makes a redirect address absolute from the request's {@code Host} header, and the application
     * never builds an address from it (ruling 7).
     */
    private static void redirect(HttpServletRequest request, HttpServletResponse response, String target) {
        response.setStatus(HttpServletResponse.SC_FOUND);
        response.setHeader(HttpHeaders.LOCATION, request.getContextPath() + target);
    }
}
