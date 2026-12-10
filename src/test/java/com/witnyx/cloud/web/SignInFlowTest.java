package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.TestOidcProvider.Mode;
import jakarta.servlet.Filter;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.Context;
import org.apache.catalina.Manager;
import org.apache.catalina.Session;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.beans.factory.annotation.Qualifier;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static com.witnyx.cloud.web.WebSecurityTest.setCookie;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The whole sign-in (plan C5A, rulings 5, 8 to 10 and amendments A3 to A7, A22 and A24; plan C5B1, rulings 9 and 10
 * and amendments A6, A12 and A13), through {@link WebSession} against
 * {@link com.witnyx.cloud.testing.TestOidcProvider}: a browser's redirects, the provider's checks, the link
 * lookup, the session and {@code GET /api/v1/me}.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignInFlowTest extends WebTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final URI NOT_INVITED = URI.create("/?signin=not-invited");
    private static final URI FAILED = URI.create("/?signin=failed");
    private static final String LOGIN_FUNCTION = "witnyx_login(text, text, text, timestamptz)";
    private static final String GONE = ": the person no longer exists or has no sign-in link";

    @Autowired
    ApplicationContext context;

    @Autowired
    LoginLinks links;

    @Autowired
    @Qualifier("webChain")
    SecurityFilterChain webChain;

    private static JsonNode json(HttpResponse<String> response) {
        return JSON.readTree(response.body());
    }

    private Manager sessions() {
        TomcatWebServer server = (TomcatWebServer) ((ServletWebServerApplicationContext) context).getWebServer();
        return ((Context) server.getTomcat().getHost().findChildren()[0]).getManager();
    }

    private Session session(WebSession browser) throws IOException {
        return sessions().findSession(browser.cookie(WebSecurity.SESSION_COOKIE));
    }

    @Test
    void aSignInLandsOnTheRootWithANewSessionIdAndMeAnswersThePerson() {
        SignedIn person = signedIn();
        WebSession session = person.session();

        Map<String, String> started = setCookie(session.chain().getFirst(), WebSecurity.SESSION_COOKIE);
        HttpResponse<String> back = session.chain().get(2);
        Map<String, String> signedIn = setCookie(back, WebSecurity.SESSION_COOKIE);
        HttpResponse<String> me = session.get("/api/v1/me");

        assertThat(started).isNotNull();
        assertThat(back.statusCode()).isEqualTo(302);
        assertThat(back.headers().firstValue("Location")).hasValue("/");
        assertThat(signedIn).isNotNull().containsEntry("path", "/").containsEntry("secure", "")
                .containsEntry("httponly", "").containsEntry("samesite", "Lax").doesNotContainKey("domain");
        assertThat(signedIn.get("value")).isNotEqualTo(started.get("value"))
                .isEqualTo(session.cookie(WebSecurity.SESSION_COOKIE));
        assertThat(session.landing()).isEqualTo(URI.create("/"));
        assertThat(session.chain().getLast().body()).isEqualTo(INDEX);
        assertThat(me.statusCode()).isEqualTo(200);
        assertThat(me.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(me.headers().firstValue("Cache-Control")).hasValueSatisfying(value -> assertThat(value)
                .contains("no-store"));
        assertThat(me.body()).isEqualTo("{\"identity\":\"" + person.identity() + "\",\"displayName\":\""
                + PERSON_NAME + "\",\"tenant\":{\"id\":\"" + person.tenant() + "\",\"name\":\""
                + directory.tenant(person.tenant()).orElseThrow().name() + "\"},\"monthlySummary\":false}");
    }

    /** Ruling 8 and amendment A31: authorization code with PKCE (S256), a nonce, openid email, the exact address. */
    @Test
    void theSignInAsksForTheCodeWithPkceANonceAndOpenidEmailAtTheRedirectAddressOfTheBaseUrl() {
        signedIn();

        assertThat(PROVIDER.lastAuthorization())
                .containsEntry("response_type", "code")
                .containsEntry("client_id", "witnyx-test")
                .containsEntry("scope", "openid email")
                .containsEntry("redirect_uri", "http://localhost:" + port + "/login/oauth2/code/oidc")
                .containsEntry("code_challenge_method", "S256")
                .containsKeys("state", "nonce", "code_challenge")
                .doesNotContainKey("response_mode");
    }

    @Test
    void aSecondSignInFindsThePersonByTheirAccountWhateverTheEmailSays() {
        SignedIn person = signedIn();

        PROVIDER.signInAs(person.subject(), "changed-" + newEmail(), false, "Someone Else");
        WebSession again = WebSession.signIn(port, PROVIDER);

        assertThat(again.landing()).isEqualTo(URI.create("/"));
        assertThat(json(again.get("/api/v1/me")).get("identity").asString()).isEqualTo(person.identity().toString());
    }

    @Test
    void aPersonWhoIsNotInvitedLandsOnNotInvitedAndStaysSignedOut(CapturedOutput output) {
        WebSession session = signIn(newSubject(), newEmail());

        assertThat(session.landing()).isEqualTo(NOT_INVITED);
        assertThat(session.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(output).contains("web sign-in refused: not invited");
    }

    @Test
    void anUnverifiedEmailLinksNoOne(CapturedOutput output) {
        UUID tenant = newTenant().id();
        String email = newEmail();
        newPerson(tenant, email);

        PROVIDER.signInAs(newSubject(), email, false, "Provider Name");
        WebSession session = WebSession.signIn(port, PROVIDER);

        assertThat(session.landing()).isEqualTo(NOT_INVITED);
        assertThat(output).contains("web sign-in refused: email not verified");
        assertThat(signIn(newSubject(), email).landing()).as("the invitation is still open").isEqualTo(URI.create("/"));
    }

    @Test
    void anAddressInvitedInTwoTenantsLinksNoOne(CapturedOutput output) {
        String email = newEmail();
        newPerson(newTenant().id(), email);
        newPerson(newTenant().id(), email);

        assertThat(signIn(newSubject(), email).landing()).isEqualTo(NOT_INVITED);
        assertThat(output).contains("web sign-in refused: invited more than once");
    }

    /** Amendment A7: a provider that puts the address in UserInfo only still links the person. */
    @Test
    void anEmailOnlyInUserInfoLinksThePerson() {
        UUID tenant = newTenant().id();
        String email = newEmail();
        UUID identity = newPerson(tenant, email);

        PROVIDER.signInAs(newSubject(), email, true, "Provider Name", Mode.EMAIL_ONLY_IN_USER_INFO);
        WebSession session = WebSession.signIn(port, PROVIDER);

        assertThat(session.landing()).isEqualTo(URI.create("/"));
        assertThat(json(session.get("/api/v1/me")).get("identity").asString()).isEqualTo(identity.toString());
    }

    /**
     * Amendments A5 and A7: Spring Security refuses each wrong token, and the browser lands on "failed". Plan C5B1,
     * amendment A12: the ID token's decoder of {@link ProviderClients} keeps every check, the {@code typ} header's
     * too.
     */
    @ParameterizedTest
    @EnumSource(value = Mode.class, names = {"WRONG_ISSUER", "WRONG_AUDIENCE", "WRONG_NONCE", "EXPIRED",
            "WRONG_KEY", "HS256_WITH_CLIENT_SECRET", "ALG_NONE", "USER_INFO_OTHER_SUBJECT", "WRONG_TYPE"})
    void aWrongTokenFailsTheSignIn(Mode mode, CapturedOutput output) {
        UUID tenant = newTenant().id();
        String email = newEmail();
        UUID identity = newPerson(tenant, email);

        PROVIDER.signInAs(newSubject(), email, true, "Provider Name", mode);
        WebSession session = WebSession.signIn(port, PROVIDER);

        assertThat(session.landing()).isEqualTo(FAILED);
        assertThat(session.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(identities.list(tenant)).singleElement().satisfies(person -> {
            assertThat(person.actor()).isEqualTo("user:" + identity);
            assertThat(person.linked()).isFalse();
        });
        assertThat(output).contains("web sign-in failed: org.springframework.security.oauth2.core."
                + "OAuth2AuthenticationException (" + (mode == Mode.WRONG_NONCE ? "invalid_nonce"
                : mode == Mode.USER_INFO_OTHER_SUBJECT ? "invalid_user_info_response" : "invalid_id_token") + ")");
    }

    @Test
    void aCallbackWithoutAStartedSignInFails() {
        WebSession session = WebSession.signedOut(port);

        HttpResponse<String> callback = session.get("/login/oauth2/code/oidc?code=forged&state=forged");

        assertThat(callback.statusCode()).isEqualTo(302);
        assertThat(callback.headers().firstValue("Location")).hasValue("/?signin=failed");
    }

    /** R2: any site may send the browser to the callback address; a failed callback never signs the person out. */
    @Test
    void aForgedCallbackLeavesASignedInPersonSignedIn(CapturedOutput output) {
        SignedIn person = signedIn();
        String id = person.session().cookie(WebSecurity.SESSION_COOKIE);

        HttpResponse<String> callback = person.session().get("/login/oauth2/code/oidc?code=x&state=y");

        assertThat(callback.statusCode()).isEqualTo(302);
        assertThat(callback.headers().firstValue("Location")).hasValue("/?signin=failed");
        assertThat(output).contains("web sign-in failed: org.springframework.security.oauth2.core."
                + "OAuth2AuthenticationException (authorization_request_not_found)");
        assertThat(person.session().get("/api/v1/me").statusCode()).isEqualTo(200);
        assertThat(person.session().cookie(WebSecurity.SESSION_COOKIE)).isEqualTo(id);
    }

    /**
     * R2: a sign-in started in a second tab and cancelled at the provider leaves the first tab's session signed in,
     * without the second sign-in's pending state and with its 8 hours.
     */
    @Test
    void aSecondSignInCancelledAtTheProviderLeavesTheSessionSignedIn(CapturedOutput output) throws IOException {
        SignedIn person = signedIn();

        HttpResponse<String> started = person.session().get(SignIn.START);
        String state = Stream.of(URI.create(started.headers().firstValue("Location").orElseThrow()).getRawQuery()
                        .split("&"))
                .filter(pair -> pair.startsWith("state="))
                .findFirst().orElseThrow().substring("state=".length());
        HttpResponse<String> cancelled = person.session().get("/login/oauth2/code/oidc?error=access_denied&state="
                + state);

        assertThat(cancelled.statusCode()).isEqualTo(302);
        assertThat(cancelled.headers().firstValue("Location")).hasValue("/?signin=failed");
        assertThat(output).contains("web sign-in failed: org.springframework.security.oauth2.core."
                + "OAuth2AuthenticationException (access_denied)");
        assertThat(person.session().get("/api/v1/me").statusCode()).isEqualTo(200);
        Session session = session(person.session());
        assertThat(Collections.list(session.getSession().getAttributeNames()))
                .containsExactly("SPRING_SECURITY_CONTEXT");
        assertThat(session.getMaxInactiveInterval()).isEqualTo(8 * 60 * 60);
    }

    /** Ruling 8 and amendment A22: the log names the identity id only, never the account, the address or a name. */
    @Test
    void noLogLineNamesTheSubjectTheAddressOrTheName(CapturedOutput output) {
        UUID tenant = newTenant().id();
        String email = newEmail();
        UUID identity = newPerson(tenant, email);
        String subject = newSubject();
        String name = "Logged Name " + UUID.randomUUID();
        String stranger = newEmail();
        String strangerSubject = newSubject();

        PROVIDER.signInAs(subject, email, true, name);
        WebSession.signIn(port, PROVIDER);
        PROVIDER.signInAs(strangerSubject, stranger, true, name);
        WebSession.signIn(port, PROVIDER);
        PROVIDER.signInAs(subject, email, true, name, Mode.WRONG_ISSUER);
        WebSession.signIn(port, PROVIDER);

        assertThat(output).contains("web sign-in identity=" + identity)
                .contains("web sign-in refused: not invited")
                .contains("web sign-in failed: ")
                .doesNotContain(subject).doesNotContain(email).doesNotContain(name)
                .doesNotContain(stranger).doesNotContain(strangerSubject).doesNotContain(PERSON_NAME);
    }

    /**
     * Amendment A3 and plan C5B1, amendment A6: a session started for a sign-in lives 3 minutes idle; a signed-in
     * one 8 hours.
     */
    @Test
    void aSessionStartedForASignInLivesThreeMinutesAndASignedInOneEightHours() throws IOException {
        WebSession started = WebSession.signedOut(port);
        HttpResponse<String> redirect = started.get(SignIn.START);
        SignedIn person = signedIn();

        assertThat(redirect.statusCode()).isEqualTo(302);
        assertThat(session(started).getMaxInactiveInterval()).isEqualTo(3 * 60);
        assertThat(session(person.session()).getMaxInactiveInterval()).isEqualTo(8 * 60 * 60);
    }

    /**
     * Ruling 8 and amendment A4: the signed-in session holds only the person, the tenant and the time, and no
     * authorized client is kept anywhere.
     */
    @Test
    void theSessionHoldsOnlyThePersonAndNoAuthorizedClientIsKept() throws IOException {
        SignedIn person = signedIn();
        Session session = session(person.session());

        List<String> attributes = Collections.list(session.getSession().getAttributeNames());
        Object stored = session.getSession().getAttribute("SPRING_SECURITY_CONTEXT");

        assertThat(attributes).containsExactly("SPRING_SECURITY_CONTEXT");
        assertThat(stored).isInstanceOfSatisfying(SecurityContext.class, security -> assertThat(
                security.getAuthentication()).isEqualTo(new WebAuthentication(new WebUser(person.identity(),
                        person.tenant()), TEST_START, TEST_START)));
        assertThat(context.getBeansOfType(OAuth2AuthorizedClientService.class))
                .containsOnlyKeys("noAuthorizedClients");
        assertThat(context.getBeansOfType(OAuth2AuthorizedClientRepository.class))
                .containsOnlyKeys("noAuthorizedClients");
        OAuth2AuthorizedClient kept = context.getBean(NoAuthorizedClients.class)
                .loadAuthorizedClient(SignIn.REGISTRATION_ID, person.identity().toString());
        assertThat(kept).isNull();
    }

    /** Amendment A6: Spring renews the CSRF token at sign-in, and the landing page hands the new one over. */
    @Test
    void theFirstChangeRightAfterTheSignInPassesTheCsrfCheck() {
        WebSession session = signedIn().session();

        HttpResponse<String> change = session.send("POST", "/api/v1/me", "{}");

        assertThat(change.statusCode()).isEqualTo(405);
        assertThat(json(change).get("error").get("code").asString()).isEqualTo("method_not_allowed");
    }

    /**
     * Amendment A6: the export form posts the cookie's raw value as {@code _csrf}, and only the export's address
     * takes a form body, only while exports are on (plan C5B1, review rulings R2 and R22; {@code ExportsControllerTest}
     * posts it). Exports are off in these tests, so a signed-in form is refused {@code 415} before its field is read,
     * and the session stays signed in.
     */
    @Test
    void whileExportsAreOffASignedInExportFormIsRefusedAndTheSessionStays() {
        WebSession session = signedIn().session();

        HttpResponse<byte[]> exported = session.postForm("/api/v1/exports", Map.of());

        assertThat(exported.statusCode()).isEqualTo(415);
        assertThat(session.get("/api/v1/me").statusCode()).isEqualTo(200);
    }

    /** Amendment A2, signed in: an unknown API address is 404 and a method the address does not take is 405. */
    @Test
    void signedInAnUnknownApiAddressIs404AndAnUnknownMethodIs405() {
        WebSession session = signedIn().session();

        HttpResponse<String> unknown = session.get("/api/v1/nope");
        HttpResponse<String> method = session.send("PATCH", "/api/v1/me", "{}");

        assertThat(unknown.statusCode()).isEqualTo(404);
        assertThat(unknown.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
        assertThat(method.statusCode()).isEqualTo(405);
        assertThat(json(method).get("error").get("code").asString()).isEqualTo("method_not_allowed");
    }

    /** Amendment A3: a signed-out request to the API starts no session. */
    @Test
    void aSignedOutRequestToTheApiStartsNoSession() {
        HttpResponse<String> me = WebSession.signedOut(port).get("/api/v1/me");

        assertThat(me.statusCode()).isEqualTo(401);
        assertThat(me.body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
        assertThat(setCookie(me, WebSecurity.SESSION_COOKIE)).isNull();
    }

    /**
     * Addresses under the API written with encoded characters, as Spring MVC would route them to its controllers:
     * {@code /%61pi} is {@code /api}, {@code v%31} is {@code v1}, and {@code %2F} is an encoded slash (R1).
     */
    static Stream<String> encodedApiAddresses() {
        return Stream.of("/%61pi/v1/me", "/api/v%31/me", "/%61pi/v1/services", "/api/v%31/services", "/api%2Fv1/me");
    }

    /**
     * Refused before any rule of the application reads the address: by the firewall, with the API's {@code 400}
     * (amendment A2), or, for an encoded slash, by Tomcat itself with its own {@code 400} page.
     */
    private static void assertRefusedUnread(String path, HttpResponse<String> answer) {
        assertThat(answer.statusCode()).isEqualTo(400);
        if (path.contains("%2F")) {
            assertThat(answer.body()).contains("<h1>HTTP Status 400 ");
        } else {
            assertThat(answer.body()).isEqualTo(WebSecurityTest.BAD_REQUEST);
        }
    }

    /** R1: signed out, an encoded address under the API is refused with a 400, never a 404 or Spring Boot's answer. */
    @ParameterizedTest
    @MethodSource("encodedApiAddresses")
    void aSignedOutEncodedApiAddressIsRefusedAndStartsNoSession(String path) {
        HttpResponse<String> answer = WebSession.signedOut(port).get(path);

        assertRefusedUnread(path, answer);
        assertThat(setCookie(answer, WebSecurity.SESSION_COOKIE)).isNull();
    }

    /** R1 and amendment A2: signed in, an encoded unknown address under the API keeps the API's error answer. */
    @Test
    void signedInAnEncodedUnknownApiAddressKeepsTheApisErrorAnswer() {
        WebSession session = signedIn().session();

        HttpResponse<String> unknown = session.get("/%61pi/v1/nope");

        assertThat(unknown.statusCode()).isEqualTo(400);
        assertThat(unknown.body()).isEqualTo(WebSecurityTest.BAD_REQUEST);
        assertThat(unknown.headers().allValues("Cache-Control")).containsExactly("no-store");
    }

    /** Ruling 9: erasing the person ends their session at its next request. */
    @Test
    void erasingThePersonEndsTheSessionAtTheNextRequest(CapturedOutput output) throws IOException {
        SignedIn person = signedIn();
        String id = person.session().cookie(WebSecurity.SESSION_COOKIE);

        identities.erase(person.tenant(), person.actor());
        HttpResponse<String> me = person.session().get("/api/v1/me");

        assertThat(me.statusCode()).isEqualTo(401);
        assertThat(me.body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
        assertThat(sessions().findSession(id)).isNull();
        assertThat(output).contains("web session ended identity=" + person.identity() + GONE);
    }

    /** Plan C5B1, ruling 10: unlinking the person ends their session at its next request. */
    @Test
    void unlinkingThePersonEndsTheirSessionAtTheNextRequest(CapturedOutput output) throws IOException {
        SignedIn person = signedIn();
        String id = person.session().cookie(WebSecurity.SESSION_COOKIE);
        assertThat(person.session().get("/api/v1/me").statusCode()).isEqualTo(200);

        identities.unlink(person.tenant(), person.actor());
        HttpResponse<String> me = person.session().get("/api/v1/me");

        assertThat(me.statusCode()).isEqualTo(401);
        assertThat(me.body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
        assertThat(sessions().findSession(id)).isNull();
        assertThat(output).contains("web session ended identity=" + person.identity() + GONE);
    }

    /**
     * Plan C5B1, ruling 10: once the person is linked again, here to another provider account a minute later, a
     * session of the old link ends at its next request, and the new one works.
     */
    @Test
    void linkingThePersonAgainEndsTheSessionOfTheOldLink(CapturedOutput output) {
        SignedIn person = signedIn();
        identities.unlink(person.tenant(), person.actor());
        clock.advance(Duration.ofMinutes(1));
        WebSession relinked = signIn(newSubject(), person.email());

        HttpResponse<String> old = person.session().get("/api/v1/me");
        HttpResponse<String> current = relinked.get("/api/v1/me");

        assertThat(relinked.landing()).isEqualTo(URI.create("/"));
        assertThat(old.statusCode()).isEqualTo(401);
        assertThat(old.body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
        assertThat(current.statusCode()).isEqualTo(200);
        assertThat(json(current).get("identity").asString()).isEqualTo(person.identity().toString());
        assertThat(output).contains("web session ended identity=" + person.identity()
                + ": the person's sign-in link was made again");
    }

    /**
     * Plan C5B1, amendment A13: a first sign-in on a clock with nanosecond digits keeps its session. The database
     * keeps the link's time to the microsecond, and the session holds the time as read back, not the clock's.
     */
    @Test
    void aFirstSignInOnAClockWithNanosecondDigitsKeepsItsSession() {
        Instant withNanos = TEST_START.plusNanos(123_456_789);
        clock.set(withNanos);
        SignedIn person = signedIn();

        HttpResponse<String> me = person.session().get("/api/v1/me");
        HttpResponse<String> again = person.session().get("/api/v1/me");

        assertThat(me.statusCode()).isEqualTo(200);
        assertThat(again.statusCode()).isEqualTo(200);
        assertThat(links.linkedAt(person.tenant(), person.identity())).hasValueSatisfying(linkedAt -> assertThat(
                linkedAt).isNotEqualTo(withNanos).isNotEqualTo(withNanos.truncatedTo(ChronoUnit.MICROS)));
    }

    /**
     * Plan C5B1, ruling 9: a database failure during the link lookup fails the sign-in. The browser lands on
     * "failed", the session that held the sign-in ends, no link is made, and one error line names the exception's
     * class, never its message. The failure here is the application's right to call the lookup taken away, and given
     * back after.
     */
    @Test
    void aDatabaseFailureDuringTheLinkLookupFailsTheSignInAndEndsItsSession(CapturedOutput output)
            throws IOException {
        UUID tenant = newTenant().id();
        String email = newEmail();
        newPerson(tenant, email);
        PROVIDER.signInAs(newSubject(), email, true, "Provider Name");

        WebSession session;
        ownerJdbc().sql("REVOKE EXECUTE ON FUNCTION " + LOGIN_FUNCTION + " FROM " + APP_ROLE).update();
        try {
            session = WebSession.signIn(port, PROVIDER);
        } finally {
            ownerJdbc().sql("GRANT EXECUTE ON FUNCTION " + LOGIN_FUNCTION + " TO " + APP_ROLE).update();
        }

        Map<String, String> started = setCookie(session.chain().getFirst(), WebSecurity.SESSION_COOKIE);
        assertThat(session.landing()).isEqualTo(FAILED);
        assertThat(started).isNotNull();
        assertThat(sessions().findSession(started.get("value"))).isNull();
        assertThat(session.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(identities.list(tenant)).singleElement().satisfies(person -> assertThat(person.linked()).isFalse());
        assertThat(output.getAll().lines().filter(line -> line.contains("the link lookup failed")).distinct())
                .singleElement().satisfies(line -> assertThat(line).containsPattern("\\bERROR\\b")
                        .containsPattern("web sign-in: the link lookup failed with [A-Za-z0-9_.$]+$"));
        assertThat(output).contains("web sign-in failed: org.springframework.security.oauth2.core."
                        + "OAuth2AuthenticationException (server_error)")
                .doesNotContain("permission denied").doesNotContain("witnyx_login(").doesNotContain(email);
    }

    /**
     * R1: an erased person's session gets nothing through an encoded address under the API: the firewall refuses
     * it before any rule reads it. The next plain request then ends the session.
     */
    @ParameterizedTest
    @MethodSource("encodedApiAddresses")
    void anErasedPersonGetsNothingThroughAnEncodedAddress(String path, CapturedOutput output) throws IOException {
        SignedIn person = signedIn();
        String id = person.session().cookie(WebSecurity.SESSION_COOKIE);

        identities.erase(person.tenant(), person.actor());
        HttpResponse<String> encoded = person.session().get(path);
        HttpResponse<String> plain = person.session().get("/api/v1/me");

        assertRefusedUnread(path, encoded);
        assertThat(plain.statusCode()).isEqualTo(401);
        assertThat(sessions().findSession(id)).isNull();
        assertThat(output).contains("web session ended identity=" + person.identity() + GONE);
    }

    /** R1: a session past its 7 days gets nothing through an encoded address under the API either. */
    @ParameterizedTest
    @MethodSource("encodedApiAddresses")
    void anExpiredSessionGetsNothingThroughAnEncodedAddress(String path) {
        SignedIn person = signedIn();

        clock.set(TEST_START.plus(Duration.ofDays(8)));
        HttpResponse<String> encoded = person.session().get(path);
        HttpResponse<String> plain = person.session().get("/api/v1/me");

        assertRefusedUnread(path, encoded);
        assertThat(plain.statusCode()).isEqualTo(401);
    }

    /**
     * R1, the second guard: the session checks are in the rule that admits {@code /api/v1/**}, and that rule reads
     * the address decoded. Here the web chain's filters run without the firewall on an encoded address: an erased
     * person's session and one past its 7 days are answered {@code 401} and ended, and a valid one passes.
     */
    @Test
    void withoutTheFirewallTheApiRuleStillChecksTheSessionOfAnEncodedAddress(CapturedOutput output) {
        SignedIn erased = signedIn();
        identities.erase(erased.tenant(), erased.actor());
        SignedIn valid = signedIn();

        Passage gone = throughTheWebChain(erased, TEST_START);
        Passage expired = throughTheWebChain(valid, TEST_START.minus(Duration.ofDays(7)));
        Passage passed = throughTheWebChain(valid, TEST_START);

        for (Passage refused : List.of(gone, expired)) {
            assertThat(refused.reached()).isFalse();
            assertThat(refused.status()).isEqualTo(401);
            assertThat(refused.body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
            assertThat(refused.ended()).isTrue();
        }
        assertThat(passed.reached()).isTrue();
        assertThat(passed.ended()).isFalse();
        assertThat(output).contains("web session ended identity=" + erased.identity() + GONE)
                .contains("web session ended identity=" + valid.identity() + ": signed in 7 days ago or more");
    }

    /** What became of a request run through the web chain's filters alone. */
    private record Passage(boolean reached, int status, String body, boolean ended) {
    }

    /**
     * A {@code GET /%61pi/v1/me} run through the web chain's filters without the firewall, as Tomcat hands it on
     * (decoded, its servlet path is {@code /api/v1/me}), in a session holding {@code person}'s sign-in at
     * {@code signedInAt}, of their link made at {@link #TEST_START}.
     */
    private Passage throughTheWebChain(SignedIn person, Instant signedInAt) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/%61pi/v1/me");
        request.setServletPath("/api/v1/me");
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, new SecurityContextImpl(
                new WebAuthentication(new WebUser(person.identity(), person.tenant()), signedInAt, TEST_START)));
        request.setSession(session);
        MockHttpServletResponse response = new MockHttpServletResponse();
        boolean[] reached = {false};
        HttpServlet api = new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) {
                reached[0] = true;
            }
        };
        try {
            new MockFilterChain(api, webChain.getFilters().toArray(Filter[]::new)).doFilter(request, response);
            return new Passage(reached[0], response.getStatus(), response.getContentAsString(), session.isInvalid());
        } catch (IOException | ServletException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Amendment A24: a session lasts 7 days from its sign-in, by the injected clock, however active it is. */
    @Test
    void aSessionEndsSevenDaysAfterItsSignIn(CapturedOutput output) {
        SignedIn person = signedIn();

        clock.set(TEST_START.plus(Duration.ofDays(7)).minusMillis(1));
        HttpResponse<String> lastMoment = person.session().get("/api/v1/me");
        clock.set(TEST_START.plus(Duration.ofDays(7)));
        HttpResponse<String> ended = person.session().get("/api/v1/me");
        clock.set(TEST_START);
        HttpResponse<String> after = person.session().get("/api/v1/me");

        assertThat(lastMoment.statusCode()).isEqualTo(200);
        assertThat(ended.statusCode()).isEqualTo(401);
        assertThat(after.statusCode()).isEqualTo(401);
        assertThat(output).contains("web session ended identity=" + person.identity()
                + ": signed in 7 days ago or more");
    }

    /** Ruling 10: signing out answers 204, clears both cookies, and the session no longer works. */
    @Test
    void signingOutAnswers204AndTheSessionNoLongerWorks() throws IOException {
        SignedIn person = signedIn();
        String id = person.session().cookie(WebSecurity.SESSION_COOKIE);

        HttpResponse<String> signedOut = person.session().logout();

        assertThat(signedOut.statusCode()).isEqualTo(204);
        assertThat(person.session().cookie(WebSecurity.SESSION_COOKIE)).isNull();
        assertThat(person.session().cookie(WebSecurity.CSRF_COOKIE)).isNull();
        assertThat(sessions().findSession(id)).isNull();
        assertThat(person.session().get("/api/v1/me").statusCode()).isEqualTo(401);
    }

    @Test
    void anotherTenantsPersonSeesOnlyTheirOwnTenant() {
        SignedIn first = signedIn();
        SignedIn second = signedIn();

        JsonNode firstMe = json(first.session().get("/api/v1/me"));
        JsonNode secondMe = json(second.session().get("/api/v1/me"));

        assertThat(firstMe.get("tenant").get("id").asString()).isEqualTo(first.tenant().toString());
        assertThat(secondMe.get("tenant").get("id").asString()).isEqualTo(second.tenant().toString());
        assertThat(secondMe.get("identity").asString()).isEqualTo(second.identity().toString());
        assertThat(second.session().get("/api/v1/me").body()).doesNotContain(first.tenant().toString());
    }

    /** Ruling 5: a person may hold two sessions; each has its own id. */
    @Test
    void twoPeopleOfOneTenantHaveTheirOwnSessions() {
        SignedIn first = signedIn();
        SignedIn second = signedIn(first.tenant());

        assertThat(first.session().cookie(WebSecurity.SESSION_COOKIE))
                .isNotEqualTo(second.session().cookie(WebSecurity.SESSION_COOKIE));
        assertThat(json(second.session().get("/api/v1/me")).get("tenant").get("id").asString())
                .isEqualTo(first.tenant().toString());
    }

    /**
     * Ruling 4: under {@code /oauth2/authorization/} only the sign-in's start exists. Any other id answers
     * {@code 404} like any other address, signed out or in, starts no session, and never reaches the log.
     */
    @Test
    void anotherRegistrationIdIs404StartsNoSessionAndIsNeverLogged(CapturedOutput output) {
        String id = "probe-" + UUID.randomUUID();
        SignedIn person = signedIn();

        HttpResponse<String> signedOut = WebSession.signedOut(port).get("/oauth2/authorization/" + id);
        HttpResponse<String> signedIn = person.session().get("/oauth2/authorization/" + id);

        for (HttpResponse<String> response : List.of(signedOut, signedIn)) {
            assertThat(response.statusCode()).isEqualTo(404);
            assertThat(response.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
            assertThat(response.headers().firstValue("Location")).isEmpty();
            assertThat(setCookie(response, WebSecurity.SESSION_COOKIE)).isNull();
        }
        assertThat(output.getAll()).doesNotContain(id);
    }

    /** Task 1's note: Spring's generated sign-in and sign-out pages are not part of the chain. */
    @Test
    void theWebChainHasTheSignInFiltersAndNoGeneratedPages() {
        Set<String> filters = Set.copyOf(webChain.getFilters().stream()
                .map(filter -> filter.getClass().getSimpleName()).toList());

        assertThat(filters).contains("OAuth2AuthorizationRequestRedirectFilter", "OAuth2LoginAuthenticationFilter",
                        "AuthorizationFilter")
                .doesNotContain("DefaultLoginPageGeneratingFilter", "DefaultLogoutPageGeneratingFilter",
                        "DefaultResourcesFilter");
        assertThat(WebSession.signedOut(port).get("/login").statusCode()).isEqualTo(404);
        assertThat(WebSession.signedOut(port).get("/logout").statusCode()).isEqualTo(404);
    }
}
