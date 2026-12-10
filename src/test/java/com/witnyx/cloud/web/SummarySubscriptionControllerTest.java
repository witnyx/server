package com.witnyx.cloud.web;

import com.witnyx.cloud.summary.SummaryRecipients;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.CredentialsExpiredException;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.UUID;

import static com.witnyx.cloud.web.ApiRequests.json;
import static com.witnyx.cloud.web.ApiRequests.withoutCsrfHeader;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The person's own switch for the monthly summary (plan C5B2, ruling 11 and interface 6): {@code PUT} and
 * {@code DELETE /api/v1/summary-subscription}, and {@code monthlySummary} in {@code GET /api/v1/me}, through
 * {@link WebSession}.
 */
class SummarySubscriptionControllerTest extends WebTest {

    private static final String PATH = "/api/v1/summary-subscription";

    @Autowired
    SummaryRecipients recipients;

    @Autowired
    SummarySubscriptionController controller;

    /** What {@code GET /api/v1/me} says about the person's monthly summary. */
    private static boolean monthlySummary(SignedIn person) {
        HttpResponse<String> me = person.session().get("/api/v1/me");
        assertThat(me.statusCode()).isEqualTo(200);
        return json(me).get("monthlySummary").asBoolean();
    }

    @Test
    void meSaysWhetherThePersonGetsTheMonthlySummary() {
        SignedIn person = signedIn();
        String start = "{\"identity\":\"" + person.identity() + "\",\"displayName\":\"" + PERSON_NAME
                + "\",\"tenant\":{\"id\":\"" + person.tenant() + "\",\"name\":\""
                + directory.tenant(person.tenant()).orElseThrow().name() + "\"},\"monthlySummary\":";

        assertThat(person.session().get("/api/v1/me").body()).isEqualTo(start + "false}");
        recipients.add(person.tenant(), person.actor());
        assertThat(person.session().get("/api/v1/me").body()).isEqualTo(start + "true}");
    }

    @Test
    void theSwitchTurnsThePersonsOwnMonthlySummaryOnAndOff() {
        SignedIn person = signedIn();

        HttpResponse<String> on = person.session().send("PUT", PATH, null);
        HttpResponse<String> again = person.session().send("PUT", PATH, null);

        assertThat(on.statusCode()).isEqualTo(204);
        assertThat(on.body()).isEmpty();
        assertThat(again.statusCode()).isEqualTo(204);
        assertThat(monthlySummary(person)).isTrue();
        assertThat(recipients.list(person.tenant())).containsExactly(person.actor());

        HttpResponse<String> off = person.session().send("DELETE", PATH, null);
        HttpResponse<String> offAgain = person.session().send("DELETE", PATH, null);

        assertThat(off.statusCode()).isEqualTo(204);
        assertThat(off.body()).isEmpty();
        assertThat(offAgain.statusCode()).isEqualTo(204);
        assertThat(monthlySummary(person)).isFalse();
        assertThat(recipients.list(person.tenant())).isEmpty();
    }

    /** The owner's {@code summary-recipient-add} and the switch share one row: the person may turn it off. */
    @Test
    void theSwitchTurnsOffARowTheOwnerAdded() {
        SignedIn person = signedIn();
        recipients.add(person.tenant(), person.actor());
        assertThat(monthlySummary(person)).isTrue();

        assertThat(person.session().send("DELETE", PATH, null).statusCode()).isEqualTo(204);

        assertThat(monthlySummary(person)).isFalse();
        assertThat(recipients.isRecipient(person.tenant(), person.actor())).isFalse();
    }

    @Test
    void anotherPersonsSwitchIsTheirOwn() {
        SignedIn person = signedIn();
        SignedIn colleague = signedIn(person.tenant());
        SignedIn stranger = signedIn();

        assertThat(person.session().send("PUT", PATH, null).statusCode()).isEqualTo(204);

        assertThat(monthlySummary(person)).isTrue();
        assertThat(monthlySummary(colleague)).isFalse();
        assertThat(monthlySummary(stranger)).isFalse();
        assertThat(colleague.session().send("DELETE", PATH, null).statusCode()).isEqualTo(204);
        assertThat(stranger.session().send("DELETE", PATH, null).statusCode()).isEqualTo(204);
        assertThat(recipients.list(person.tenant())).containsExactly(person.actor());
        assertThat(recipients.list(stranger.tenant())).isEmpty();
    }

    /** Ruling 11: an erased person's session ends at its next request, and the switch changes nothing. */
    @Test
    void anErasedPersonIs401AndNothingIsWritten() {
        for (String method : List.of("PUT", "DELETE")) {
            SignedIn person = signedIn();
            SignedIn colleague = signedIn(person.tenant());
            recipients.add(person.tenant(), colleague.actor());
            identities.erase(person.tenant(), person.actor());

            HttpResponse<String> answer = person.session().send(method, PATH, null);

            assertThat(answer.statusCode()).as(method).isEqualTo(401);
            assertThat(answer.body()).as(method).isEqualTo(WebSecurityTest.SIGNED_OUT);
            assertThat(recipients.list(person.tenant())).as(method).containsExactly(colleague.actor());
        }
    }

    /**
     * A person erased after the session checked them and before the switch writes: the controller answers as the
     * check would ({@code CredentialsExpiredException}, a {@code 401}) and adds no row.
     */
    @Test
    void aPersonErasedJustBeforeTheSwitchIsRefusedAndNotAdded() {
        UUID tenant = newTenant().id();
        UUID identity = newPerson(tenant, newEmail());
        identities.erase(tenant, "user:" + identity);

        assertThatThrownBy(() -> controller.subscribe(new WebUser(identity, tenant)))
                .isInstanceOf(CredentialsExpiredException.class);
        assertThat(recipients.list(tenant)).isEmpty();
    }

    @Test
    void signedOutTheSwitchIs401() {
        WebSession out = WebSession.signedOut(port);
        assertThat(out.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(out.cookie(WebSecurity.CSRF_COOKIE)).as("the CSRF cookie, from the answer above").isNotNull();

        for (String method : List.of("PUT", "DELETE")) {
            HttpResponse<String> answer = out.send(method, PATH, null);

            assertThat(answer.statusCode()).as(method).isEqualTo(401);
            assertThat(answer.body()).as(method).isEqualTo(WebSecurityTest.SIGNED_OUT);
        }
    }

    @Test
    void eachChangeNeedsTheCsrfTokenAndChangesNothingWithoutIt() {
        SignedIn person = signedIn();
        SignedIn colleague = signedIn(person.tenant());
        recipients.add(person.tenant(), person.actor());

        HttpResponse<String> off = withoutCsrfHeader(port, person.session(), "DELETE", PATH, null);
        HttpResponse<String> on = withoutCsrfHeader(port, colleague.session(), "PUT", PATH, null);

        for (HttpResponse<String> answer : List.of(off, on)) {
            assertThat(answer.statusCode()).isEqualTo(403);
            assertThat(answer.body()).isEqualTo(WebSecurityTest.CSRF_REFUSED);
        }
        assertThat(recipients.list(person.tenant())).containsExactly(person.actor());
    }

    /** Amendment A2 of plan C5A, signed in: a method the address does not take is the API's own {@code 405}. */
    @Test
    void aMethodTheAddressDoesNotTakeIs405() {
        SignedIn person = signedIn();

        for (String method : List.of("GET", "POST", "PATCH")) {
            HttpResponse<String> answer = person.session().send(method, PATH, null);

            assertThat(answer.statusCode()).as(method).isEqualTo(405);
            assertThat(answer.body()).as(method).isEqualTo("{\"error\":{\"code\":\"method_not_allowed\","
                    + "\"message\":\"this method is not allowed at this address\"}}");
        }
        assertThat(recipients.list(person.tenant())).isEmpty();
    }
}
