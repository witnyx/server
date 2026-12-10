package com.witnyx.cloud.web;

import org.apache.catalina.Session;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.core.context.SecurityContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import static com.witnyx.cloud.web.WebSecurityTest.setCookie;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Self-service sign-up through the sign-in, the API and the session (plan M7; clean-slate spec section 8.4): who is
 * offered it, what the session holds, what one submission makes, how the form is checked and limited, and that an
 * invited, unverified or doubly invited address is answered as before.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignUpFlowTest extends SignUpWebTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired
    SignedInSessions registry;

    private static JsonNode json(HttpResponse<String> response) {
        return JSON.readTree(response.body());
    }

    @Test
    void aVerifiedAccountNoOneKnowsIsOfferedASignUpInASessionWithANewIdThatHoldsOnlyIt(CapturedOutput output)
            throws IOException {
        String subject = newSubject();
        String email = newEmail();

        WebSession browser = offered(subject, email);

        String started = setCookie(browser.chain().getFirst(), WebSecurity.SESSION_COOKIE).get("value");
        HttpResponse<String> back = browser.chain().get(2);
        assertThat(back.statusCode()).isEqualTo(302);
        assertThat(back.headers().firstValue("Location")).hasValue("/signup");
        assertThat(browser.cookie(WebSecurity.SESSION_COOKIE)).isNotEqualTo(started);
        assertThat(browser.chain().getLast().body()).isEqualTo(INDEX);
        Session session = session(browser);
        assertThat(Collections.list(session.getSession().getAttributeNames()))
                .containsExactlyInAnyOrder(PendingSignUp.ATTRIBUTE, PendingSignIns.PLACE);
        assertThat(session.getMaxInactiveInterval()).isEqualTo(15 * 60);
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(401);
        HttpResponse<String> terms = browser.get(SignUpController.PATH);
        assertThat(terms.statusCode()).isEqualTo(200);
        assertThat(terms.body()).isEqualTo("{\"termsUrl\":\"" + WEBSITE + "/beta-terms.html\",\"termsVersion\":\""
                + TERMS + "\",\"dpaUrl\":\"" + WEBSITE + "/processing-agreement.html\",\"dpaVersion\":\"" + DPA
                + "\"}");
        assertThat(output).contains("web sign-up offered").doesNotContain(email).doesNotContain(subject);
    }

    @Test
    void oneSubmissionMakesTheWorkspaceAndSignsThePersonInWithANewSessionId(CapturedOutput output)
            throws IOException {
        String email = newEmail();
        WebSession browser = offered(newSubject(), email);
        String offeredId = browser.cookie(WebSecurity.SESSION_COOKIE);
        String workspace = "Acme " + UUID.randomUUID();

        HttpResponse<String> created = browser.send("POST", SignUpController.PATH, form(workspace, "Dana Example"));

        assertThat(created.statusCode()).isEqualTo(201);
        JsonNode me = json(created);
        UUID identity = UUID.fromString(me.get("identity").asString());
        UUID tenant = UUID.fromString(me.get("tenant").get("id").asString());
        assertThat(me.get("displayName").asString()).isEqualTo("Dana Example");
        assertThat(me.get("tenant").get("name").asString()).isEqualTo(workspace);
        assertThat(me.get("monthlySummary").asBoolean()).isFalse();
        assertThat(browser.cookie(WebSecurity.SESSION_COOKIE)).isNotEqualTo(offeredId);
        assertThat(browser.get("/api/v1/me").body()).isEqualTo(created.body());
        assertThat(identities.resolve(tenant, "user:" + identity)).hasValueSatisfying(person ->
                assertThat(person.email()).isEqualTo(email));
        Session session = session(browser);
        assertThat(Collections.list(session.getSession().getAttributeNames()))
                .containsExactly("SPRING_SECURITY_CONTEXT");
        assertThat(session.getSession().getAttribute("SPRING_SECURITY_CONTEXT"))
                .isInstanceOfSatisfying(SecurityContext.class, context -> assertThat(context.getAuthentication())
                        .isEqualTo(new WebAuthentication(new WebUser(identity, tenant), TEST_START, TEST_START)));
        assertThat(session.getMaxInactiveInterval()).isEqualTo(8 * 60 * 60);
        assertThat(browser.get(SignUpController.PATH).statusCode()).isEqualTo(404);
        assertThat(browser.send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}").statusCode()).isEqualTo(201);
        assertThat(output).contains("web sign-up identity=" + identity + " tenant=" + tenant)
                .doesNotContain(email).doesNotContain(workspace).doesNotContain("Dana Example");
        awaitLine(output, "sign-up: no notice was sent to the owner: alerts are off, and only they send mail");
    }

    /**
     * The sign-up signs a person in without the sign-in's success handler, so it registers the session itself
     * (plan M9d, scan F5): the person holds one place, and the sixth session of the person ends the sign-up's own.
     */
    @Test
    void aSignUpRegistersItsSessionAsTheSignedInOneOfThePerson() {
        String subject = newSubject();
        String email = newEmail();
        WebSession browser = offered(subject, email);

        HttpResponse<String> created = browser.send("POST", SignUpController.PATH, form("Acme " + UUID.randomUUID(),
                "Dana Example"));

        assertThat(created.statusCode()).isEqualTo(201);
        UUID identity = UUID.fromString(json(created).get("identity").asString());
        assertThat(registry.held(identity)).isEqualTo(1);
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(200);
        for (int i = 0; i < 5; i++) {
            clock.advance(Duration.ofMinutes(1));
            signIn(subject, email);
        }
        assertThat(registry.held(identity)).isEqualTo(5);
        assertThat(browser.get("/api/v1/me").statusCode()).as("the sign-up's session was the oldest").isEqualTo(401);
    }

    @Test
    void theFormNeedsBothNamesBothBoxesAndTheCurrentVersions() {
        WebSession browser = offered(newSubject(), newEmail());

        List<String[]> refused = List.of(
                new String[] {"{\"workspaceName\":\"\",\"displayName\":\"Dana\",\"termsVersion\":\"" + TERMS
                        + "\",\"dpaVersion\":\"" + DPA + "\"}", "400", SignUpController.NAME_RULE},
                new String[] {"{\"workspaceName\":\"" + "w".repeat(201) + "\",\"displayName\":\"Dana\","
                        + "\"termsVersion\":\"" + TERMS + "\",\"dpaVersion\":\"" + DPA + "\"}", "400",
                        SignUpController.NAME_RULE},
                new String[] {"{\"workspaceName\":\"Acme\",\"displayName\":\"Da\\tna\",\"termsVersion\":\""
                        + TERMS + "\",\"dpaVersion\":\"" + DPA + "\"}", "400", SignUpController.DISPLAY_NAME_RULE},
                new String[] {"{\"workspaceName\":\"Acme\",\"displayName\":\"Dana\",\"termsVersion\":null,"
                        + "\"dpaVersion\":\"" + DPA + "\"}", "400", SignUpController.ACCEPT_RULE},
                new String[] {"{\"workspaceName\":\"Acme\",\"displayName\":\"Dana\",\"termsVersion\":\"" + TERMS
                        + "\",\"dpaVersion\":\"2026-01-01\"}", "409",
                        ApiErrorCode.VERSIONS_CHANGED.message()});
        for (String[] attempt : refused) {
            HttpResponse<String> answer = browser.send("POST", SignUpController.PATH, attempt[0]);
            assertThat(answer.statusCode()).as(attempt[0]).isEqualTo(Integer.parseInt(attempt[1]));
            assertThat(json(answer).get("error").get("message").asString()).isEqualTo(attempt[2]);
        }
    }

    @Test
    void afterFiveSubmissionsTheSixthEndsTheSignUp(CapturedOutput output) {
        WebSession browser = offered(newSubject(), newEmail());
        String unticked = "{\"workspaceName\":\"Acme\",\"displayName\":\"Dana\",\"termsVersion\":null,"
                + "\"dpaVersion\":null}";
        for (int i = 0; i < PendingSignUp.MAX_ATTEMPTS; i++) {
            assertThat(browser.send("POST", SignUpController.PATH, unticked).statusCode()).isEqualTo(400);
        }

        HttpResponse<String> sixth = browser.send("POST", SignUpController.PATH, form("Acme", "Dana"));

        assertThat(sixth.statusCode()).isEqualTo(401);
        assertThat(sixth.body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
        assertThat(browser.get(SignUpController.PATH).statusCode()).isEqualTo(401);
        assertThat(output).contains("web sign-up ended: 5 attempts");
    }

    @Test
    void aSignUpOfferedThirtyMinutesAgoHasEnded(CapturedOutput output) {
        WebSession browser = offered(newSubject(), newEmail());
        clock.set(TEST_START.plus(Duration.ofMinutes(30)));

        assertThat(browser.get(SignUpController.PATH).statusCode()).isEqualTo(401);
        clock.set(TEST_START);
        assertThat(browser.get(SignUpController.PATH).statusCode()).isEqualTo(401);
        assertThat(output).contains("web sign-up ended: offered 30 minutes ago or more");
    }

    @Test
    void theAccountLinkedSinceTheOfferIsToldToSignInAgain(CapturedOutput output) {
        String subject = newSubject();
        WebSession first = offered(subject, newEmail());
        WebSession second = offered(subject, newEmail());
        assertThat(first.send("POST", SignUpController.PATH, form("First", "Dana")).statusCode()).isEqualTo(201);

        HttpResponse<String> again = second.send("POST", SignUpController.PATH, form("Second", "Dana"));

        assertThat(again.statusCode()).isEqualTo(409);
        assertThat(json(again).get("error").get("code").asString()).isEqualTo("sign_in_again");
        assertThat(second.get(SignUpController.PATH).statusCode()).isEqualTo(401);
        assertThat(output).contains("web sign-up refused: the account is linked already");
    }

    @Test
    void anAddressInvitedSinceTheOfferIsToldToSignInAgainExactlyAsALinkedAccountIs(CapturedOutput output) {
        String email = newEmail();
        WebSession browser = offered(newSubject(), email);
        newPerson(newTenant().id(), email);

        HttpResponse<String> answer = browser.send("POST", SignUpController.PATH, form("Acme", "Dana"));

        assertThat(answer.statusCode()).isEqualTo(409);
        assertThat(answer.body()).isEqualTo("{\"error\":{\"code\":\"sign_in_again\",\"message\":\""
                + ApiErrorCode.SIGN_IN_AGAIN.message() + "\"}}");
        assertThat(output).contains("web sign-up refused: the address is invited");
    }

    @Test
    void anInvitedPersonSignsInAsBeforeAndIsNotOfferedASignUp() {
        SignedIn person = signedIn();

        assertThat(person.session().landing()).isEqualTo(URI.create("/"));
        assertThat(person.session().get(SignUpController.PATH).statusCode()).isEqualTo(404);
    }

    @Test
    void anUnverifiedOrDoublyInvitedAddressIsRefusedAsBefore(CapturedOutput output) {
        PROVIDER.signInAs(newSubject(), newEmail(), false, "Provider Name");
        assertThat(WebSession.signIn(port, PROVIDER).landing()).isEqualTo(URI.create("/?signin=not-invited"));
        String twice = newEmail();
        newPerson(newTenant().id(), twice);
        newPerson(newTenant().id(), twice);
        assertThat(signIn(newSubject(), twice).landing()).isEqualTo(URI.create("/?signin=not-invited"));

        assertThat(output).contains("web sign-in refused: email not verified")
                .contains("web sign-in refused: invited more than once");
    }

    @Test
    void signedOutTheApiAnswers401AndThePagesAreTheWebApp() {
        WebSession browser = WebSession.signedOut(port);

        assertThat(browser.get(SignUpController.PATH).body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
        assertThat(browser.get("/signup").body()).isEqualTo(INDEX);
        assertThat(browser.get("/welcome").body()).isEqualTo(INDEX);
    }

    @Test
    void aSubmissionWithoutTheCsrfTokenIsRefused() {
        WebSession browser = offered(newSubject(), newEmail());

        HttpResponse<String> answer = WithoutCsrf.send(port, browser, "POST", SignUpController.PATH,
                "application/json", form("Acme", "Dana"));

        assertThat(answer.statusCode()).isEqualTo(403);
        assertThat(answer.body()).isEqualTo(WebSecurityTest.CSRF_REFUSED);
    }

    @Test
    void aNormalSignInAfterAnOfferLeavesNoSignUpInTheSignedInSession() throws IOException {
        WebSession browser = offered(newSubject(), newEmail());
        SignedIn invited = signedIn();
        PROVIDER.signInAs(invited.subject(), invited.email(), true, "Provider Name");

        browser.signInAgain(PROVIDER);

        assertThat(browser.landing()).isEqualTo(URI.create("/"));
        assertThat(Collections.list(session(browser).getSession().getAttributeNames()))
                .containsExactly("SPRING_SECURITY_CONTEXT");
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(200);
        assertThat(browser.get(SignUpController.PATH).statusCode()).isEqualTo(404);
    }

    @Test
    void anOfferedSessionHoldsAPlaceUntilEachWayTheSignUpEndsAndEachGivesItBackOnce() {
        PendingSignIns places = context.getBean(PendingSignIns.class);
        int before = places.held();

        WebSession done = offered(newSubject(), newEmail());
        assertThat(places.held()).isEqualTo(before + 1);
        assertThat(done.send("POST", SignUpController.PATH, form("Acme " + UUID.randomUUID(), "Dana")).statusCode())
                .isEqualTo(201);
        assertThat(places.held()).as("after success").isEqualTo(before);

        String email = newEmail();
        WebSession invited = offered(newSubject(), email);
        newPerson(newTenant().id(), email);
        assertThat(invited.send("POST", SignUpController.PATH, form("Acme", "Dana")).statusCode()).isEqualTo(409);
        assertThat(places.held()).as("after an invitation").isEqualTo(before);

        String subject = newSubject();
        WebSession first = offered(subject, newEmail());
        WebSession second = offered(subject, newEmail());
        assertThat(places.held()).isEqualTo(before + 2);
        first.send("POST", SignUpController.PATH, form("First " + UUID.randomUUID(), "Dana"));
        assertThat(second.send("POST", SignUpController.PATH, form("Second", "Dana")).statusCode()).isEqualTo(409);
        assertThat(places.held()).as("after a link").isEqualTo(before);

        WebSession sixth = offered(newSubject(), newEmail());
        for (int i = 0; i <= PendingSignUp.MAX_ATTEMPTS; i++) {
            sixth.send("POST", SignUpController.PATH, "{");
        }
        assertThat(places.held()).as("after six submissions").isEqualTo(before);

        WebSession late = offered(newSubject(), newEmail());
        clock.set(TEST_START.plus(Duration.ofMinutes(30)));
        assertThat(late.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(places.held()).as("after the lifetime").isEqualTo(before);
    }

    @Test
    void aRequestToTheApiEndsASignUpPastItsThirtyMinutesAndNoOtherDoes(CapturedOutput output) throws IOException {
        WebSession browser = offered(newSubject(), newEmail());
        clock.set(TEST_START.plus(Duration.ofMinutes(29)));
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(session(browser)).isNotNull();

        clock.set(TEST_START.plus(Duration.ofMinutes(30)));
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(401);

        assertThat(session(browser)).isNull();
        assertThat(output).contains("web sign-up ended: offered 30 minutes ago or more");
    }

    @Test
    void sixMalformedBodiesEndTheSignUp() throws IOException {
        WebSession browser = offered(newSubject(), newEmail());
        for (int i = 0; i < PendingSignUp.MAX_ATTEMPTS; i++) {
            assertThat(browser.send("POST", SignUpController.PATH, "{").statusCode()).isEqualTo(400);
        }

        assertThat(browser.send("POST", SignUpController.PATH, "{").statusCode()).isEqualTo(401);
        assertThat(session(browser)).isNull();
    }

    @Test
    void theSignUpsSignInRenewsTheCsrfToken() {
        WebSession browser = offered(newSubject(), newEmail());

        String before = setCookie(browser.chain().getFirst(), WebSecurity.CSRF_COOKIE).get("value");

        assertThat(before).isNotEmpty();
        assertThat(browser.cookie(WebSecurity.CSRF_COOKIE)).isNotEqualTo(before);
    }

    @Test
    void theSubmissionThatMakesTheWorkspaceRenewsTheCsrfTokenToo() {
        WebSession browser = offered(newSubject(), newEmail());
        String offeredToken = browser.cookie(WebSecurity.CSRF_COOKIE);

        HttpResponse<String> created = browser.send("POST", SignUpController.PATH, form("Acme", "Dana"));

        assertThat(created.statusCode()).isEqualTo(201);
        assertThat(offeredToken).isNotEmpty();
        assertThat(setCookie(created, WebSecurity.CSRF_COOKIE)).containsEntry("value", "");
        assertThat(browser.cookie(WebSecurity.CSRF_COOKIE)).isNotEqualTo(offeredToken);
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(200);
        assertThat(browser.send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}").statusCode()).isEqualTo(201);
    }

    @Test
    void anErrorCallbackLeavesASessionHoldingASignUpAsItWas() throws IOException {
        WebSession browser = offered(newSubject(), newEmail());

        HttpResponse<String> callback = browser.get("/login/oauth2/code/oidc?error=access_denied");

        assertThat(callback.statusCode()).isEqualTo(302);
        assertThat(callback.headers().firstValue("Location")).hasValue("/?signin=failed");
        assertThat(session(browser)).isNotNull();
        assertThat(browser.get(SignUpController.PATH).statusCode()).isEqualTo(200);
    }

    @Test
    void anInvitationSinceTheOfferEndsTheSession() throws IOException {
        String email = newEmail();
        WebSession browser = offered(newSubject(), email);
        newPerson(newTenant().id(), email);

        assertThat(browser.send("POST", SignUpController.PATH, form("Acme", "Dana")).statusCode()).isEqualTo(409);

        assertThat(session(browser)).isNull();
    }

    @Test
    void theOtherRefusedFormsAreTold() {
        WebSession browser = offered(newSubject(), newEmail());
        String bidi = "Da" + (char) 0x202e + "na";
        List<String[]> refused = List.of(
                new String[] {"{\"workspaceName\":\"Acme\",\"displayName\":\"Dana\",\"termsVersion\":\"" + TERMS
                        + "\",\"dpaVersion\":null}", "400", SignUpController.ACCEPT_RULE},
                new String[] {"{\"workspaceName\":\"Acme\",\"displayName\":\"Dana\",\"termsVersion\":\"2026-01-01\","
                        + "\"dpaVersion\":\"" + DPA + "\"}", "409", ApiErrorCode.VERSIONS_CHANGED.message()},
                new String[] {"{\"workspaceName\":\"Acme\",\"displayName\":\"" + "d".repeat(201)
                        + "\",\"termsVersion\":\"" + TERMS + "\",\"dpaVersion\":\"" + DPA + "\"}", "400",
                        SignUpController.DISPLAY_NAME_RULE},
                new String[] {"{\"workspaceName\":\"Acme\",\"displayName\":\"" + bidi + "\",\"termsVersion\":\""
                        + TERMS + "\",\"dpaVersion\":\"" + DPA + "\"}", "400", SignUpController.DISPLAY_NAME_RULE});
        for (String[] attempt : refused) {
            HttpResponse<String> answer = browser.send("POST", SignUpController.PATH, attempt[0]);
            assertThat(answer.statusCode()).as(attempt[0]).isEqualTo(Integer.parseInt(attempt[1]));
            assertThat(json(answer).get("error").get("message").asString()).isEqualTo(attempt[2]);
        }
    }

    @Test
    void aSignedInPostIsAnsweredAsAGet() {
        WebSession person = signedIn().session();

        HttpResponse<String> post = person.send("POST", SignUpController.PATH, form("Acme", "Dana"));

        assertThat(post.statusCode()).isEqualTo(404);
        assertThat(post.body()).isEqualTo(person.get(SignUpController.PATH).body());
    }

    /** Waits up to 10 seconds for {@code line}, which the notice's own thread writes. */
    private static void awaitLine(CapturedOutput output, String line) {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!output.getAll().contains(line)) {
            assertThat(System.nanoTime()).as("the line %s never came", line).isLessThan(deadline);
            Thread.onSpinWait();
        }
    }
}
