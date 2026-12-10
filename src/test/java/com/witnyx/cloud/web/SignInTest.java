package com.witnyx.cloud.web;

import jakarta.servlet.http.HttpServletRequest;
import org.apache.catalina.session.TooManyActiveSessionsException;
import org.apache.tomcat.util.http.InvalidParameterException;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The client registration of the sign-in (plan C5A, rulings 7 and 8, amendments A5, A7 and A31), built from the
 * settings with nothing asked of the provider; a failed sign-in whose session another request ended a moment before
 * (plan C5B1, ruling 11); and how the start answers its failures (plan C5B1, ruling R5), through Spring's own redirect
 * filter.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignInTest {

    private static final WebProperties.Oidc OIDC = new WebProperties.Oidc("https://idp.example.com/realms/rl",
            URI.create("https://idp.example.com/realms/rl/auth"), URI.create("https://idp.example.com/realms/rl/token"),
            URI.create("https://idp.example.com/realms/rl/certs"), null, "witnyx", "client-secret-value", null,
            null);

    private static WebProperties on(WebProperties.Oidc oidc) {
        return new WebProperties(true, URI.create("https://app.example.com"), oidc, false, null, null);
    }

    @Test
    void theRegistrationIsTheCodeFlowWithPkceClientSecretBasicAndOpenidEmail() {
        ClientRegistration registration = SignIn.registration(on(OIDC));

        assertThat(registration.getRegistrationId()).isEqualTo("oidc").isEqualTo(SignIn.REGISTRATION_ID);
        assertThat(registration.getClientId()).isEqualTo("witnyx");
        assertThat(registration.getClientSecret()).isEqualTo("client-secret-value");
        assertThat(registration.getClientAuthenticationMethod())
                .isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(registration.getAuthorizationGrantType()).isEqualTo(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(registration.getScopes()).containsExactlyInAnyOrder("openid", "email");
        assertThat(registration.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(SignIn.START).isEqualTo("/oauth2/authorization/oidc");
    }

    /** Ruling 7: the redirect address comes from base-url, and the endpoints and issuer exactly as set. */
    @Test
    void theRegistrationTakesEveryAddressFromTheSettings() {
        ClientRegistration.ProviderDetails provider = SignIn.registration(on(OIDC)).getProviderDetails();

        assertThat(SignIn.registration(on(OIDC)).getRedirectUri())
                .isEqualTo("https://app.example.com/login/oauth2/code/oidc");
        assertThat(provider.getIssuerUri()).isEqualTo("https://idp.example.com/realms/rl");
        assertThat(provider.getAuthorizationUri()).isEqualTo("https://idp.example.com/realms/rl/auth");
        assertThat(provider.getTokenUri()).isEqualTo("https://idp.example.com/realms/rl/token");
        assertThat(provider.getJwkSetUri()).isEqualTo("https://idp.example.com/realms/rl/certs");
        assertThat(provider.getUserInfoEndpoint().getUserNameAttributeName()).isEqualTo("sub");
        assertThat(provider.getConfigurationMetadata()).isEmpty();
    }

    /** Amendment A7: UserInfo is read only when its address is set. */
    @Test
    void userInfoIsReadOnlyWhenItsAddressIsSet() {
        WebProperties.Oidc withUserInfo = new WebProperties.Oidc(OIDC.issuer(), OIDC.authorizationUri(),
                OIDC.tokenUri(), OIDC.jwkSetUri(), URI.create("https://idp.example.com/realms/rl/userinfo"),
                OIDC.clientId(), OIDC.clientSecret(), null, null);

        assertThat(SignIn.registration(on(OIDC)).getProviderDetails().getUserInfoEndpoint().getUri()).isNull();
        assertThat(SignIn.registration(on(withUserInfo)).getProviderDetails().getUserInfoEndpoint().getUri())
                .isEqualTo("https://idp.example.com/realms/rl/userinfo");
    }

    @Test
    void theWebAuthenticationNamesTheIdentityAndHoldsNothingElse() {
        WebUser user = new WebUser(UUID.randomUUID(), UUID.randomUUID());
        Instant linkedAt = Instant.parse("2026-11-16T07:00:00.123456Z");
        WebAuthentication authentication = new WebAuthentication(user, Instant.EPOCH, linkedAt);

        assertThat(authentication.getPrincipal()).isEqualTo(user);
        assertThat(authentication.getName()).isEqualTo(user.identity().toString());
        assertThat(authentication.getCredentials()).isNull();
        assertThat(authentication.getAuthorities()).isEmpty();
        assertThat(authentication.isAuthenticated()).isTrue();
        assertThat(authentication.signedInAt()).isEqualTo(Instant.EPOCH);
        assertThat(authentication.linkedAt()).isEqualTo(linkedAt);
        assertThat(user.actor()).isEqualTo("user:" + user.identity());
    }

    /** Plan C5B1, ruling 10: two sessions of one person differ when their links were made at different times. */
    @Test
    void theWebAuthenticationsOfTwoLinksAreNotEqual() {
        WebUser user = new WebUser(UUID.randomUUID(), UUID.randomUUID());
        Instant linkedAt = Instant.parse("2026-11-16T07:00:00.123456Z");

        assertThat(new WebAuthentication(user, Instant.EPOCH, linkedAt))
                .isEqualTo(new WebAuthentication(user, Instant.EPOCH, linkedAt))
                .hasSameHashCodeAs(new WebAuthentication(user, Instant.EPOCH, linkedAt))
                .isNotEqualTo(new WebAuthentication(user, Instant.EPOCH, linkedAt.plusNanos(1_000)));
    }

    /**
     * Plan C5B1, ruling 11: a failed sign-in whose session another request invalidated a moment before still sends
     * the browser to {@code /?signin=failed}; the session is simply already gone.
     */
    @Test
    void aFailedSignInWhoseSessionIsAlreadyGoneStillLandsOnFailed() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/login/oauth2/code/oidc");
        request.setSession(new GoneSession());
        MockHttpServletResponse response = new MockHttpServletResponse();
        SignIn.Failed failed = new SignIn.Failed(new HttpSessionSecurityContextRepository(),
                new HttpSessionOAuth2AuthorizationRequestRepository(),
                new PendingSignIns(new LimitProperties(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 100_000), Clock.systemUTC()));

        failed.onAuthenticationFailure(request, response,
                new OAuth2AuthenticationException(new OAuth2Error("access_denied")));

        assertThat(response.getStatus()).isEqualTo(302);
        assertThat(response.getHeader("Location")).isEqualTo("/?signin=failed");
    }

    /**
     * Plan M7: a sign-up offered to a session that is signed in already, as a second tab's sign-in with another
     * account, is answered as "not invited" (ruling R2), and the session keeps its person and holds no sign-up.
     */
    @Test
    void aSignUpOfferedToASignedInSessionLeavesItsPersonSignedIn() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/login/oauth2/code/oidc");
        MockHttpSession session = new MockHttpSession();
        WebAuthentication signedIn = new WebAuthentication(new WebUser(UUID.randomUUID(), UUID.randomUUID()),
                Instant.EPOCH, Instant.EPOCH);
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(signedIn));
        request.setSession(session);
        MockHttpServletResponse response = new MockHttpServletResponse();
        SignIn.Failed failed = new SignIn.Failed(new HttpSessionSecurityContextRepository(),
                new HttpSessionOAuth2AuthorizationRequestRepository(),
                new PendingSignIns(new LimitProperties(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 100_000), Clock.systemUTC()));

        failed.onAuthenticationFailure(request, response, new SignIn.SignUpOffered(
                new PendingSignUp("https://idp.example.com", "subject", "dana@example.com", Instant.EPOCH)));

        assertThat(response.getStatus()).isEqualTo(302);
        assertThat(response.getHeader("Location")).isEqualTo("/?signin=not-invited");
        assertThat(session.isInvalid()).isFalse();
        assertThat(session.getAttribute(PendingSignUp.ATTRIBUTE)).isNull();
        assertThat(session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY))
                .isEqualTo(new SecurityContextImpl(signedIn));
    }

    /** Amendment A6: a start refused at the cap of pending sign-ins is answered {@code 503} with the busy page. */
    @Test
    void aStartPastThePendingCapIsTheBusyPage() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        start(new SignIn.PendingSignInsFull(), response);

        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getContentAsString()).isEqualTo(SessionCapFilter.BUSY_PAGE);
    }

    /** Tomcat's refusal at its cap on sessions goes on, however deep, so that {@link SessionCapFilter} answers. */
    @Test
    void tomcatsSessionCapGoesOnToTheSessionCapFilter() {
        TooManyActiveSessionsException full = new TooManyActiveSessionsException(
                "createSession: Too many active sessions", 3);

        assertThatThrownBy(() -> start(new IllegalStateException("wrapped", full), new MockHttpServletResponse()))
                .isInstanceOf(AuthenticationException.class).rootCause().isSameAs(full);
    }

    /**
     * Ruling R5: a parameter that Tomcat cannot decode goes on as Tomcat's own exception, bare, so that Tomcat answers
     * {@code 400} and logs it only at debug level.
     */
    @Test
    void anUndecodableParameterGoesOnBare() {
        InvalidParameterException undecodable = new InvalidParameterException(
                "Character decoding failed. Parameter [x] with value [MARKER%ZZ] has been ignored.", 400);

        assertThatThrownBy(() -> start(undecodable, new MockHttpServletResponse())).isSameAs(undecodable);
    }

    /** Ruling R5: any other failure is {@code 500} with one fixed error line naming its class, never its message. */
    @Test
    void anyOtherFailureIs500WithOneFixedLine(CapturedOutput output) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        int before = output.getAll().length();

        start(new IllegalArgumentException("MARKER from the request"), response);

        String logged = output.getAll().substring(before);
        assertThat(response.getStatus()).isEqualTo(500);
        assertThat(logged.lines().toList()).singleElement().satisfies(line -> assertThat(line)
                .containsPattern("\\bERROR\\b").endsWith("web sign-in: the start failed with "
                        + "java.lang.IllegalArgumentException"));
        assertThat(logged).doesNotContain("MARKER");
    }

    /**
     * Spring's redirect filter, with {@link SignIn.StartFailuresPassOn}, on a start whose resolver fails with
     * {@code failure}.
     */
    private static void start(RuntimeException failure, MockHttpServletResponse response) throws Exception {
        OAuth2AuthorizationRequestRedirectFilter filter = new SignIn.StartFailuresPassOn().postProcess(
                new OAuth2AuthorizationRequestRedirectFilter(new OAuth2AuthorizationRequestResolver() {

                    @Override
                    public @Nullable OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
                        throw failure;
                    }

                    @Override
                    public @Nullable OAuth2AuthorizationRequest resolve(HttpServletRequest request, String id) {
                        throw failure;
                    }
                }));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", SignIn.START);
        request.setServletPath(SignIn.START);

        filter.doFilter(request, response, new MockFilterChain());
    }

    /** A session that another request invalidated between {@code getSession(false)} and {@code invalidate()}. */
    static final class GoneSession extends MockHttpSession {

        @Override
        public void invalidate() {
            throw new IllegalStateException("invalidate: Session already invalidated");
        }
    }
}
