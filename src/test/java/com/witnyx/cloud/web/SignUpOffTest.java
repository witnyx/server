package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContext;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * With {@code witnyx.signup.enabled} false, as by default, nothing of plan M7 answers (clean-slate spec section
 * 8.4, "While it is off, nothing changes from today's behaviour"): a verified account no one knows is refused as
 * before, the sign-up's address answers exactly as an address that does not exist, the two pages are refused like any
 * other unknown page, and the controller does not exist. It runs in the context every {@link WebTest} shares.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignUpOffTest extends WebTest {

    @Autowired
    ApplicationContext context;

    @Test
    void aVerifiedAccountNoOneKnowsIsRefusedAsBefore(CapturedOutput output) {
        WebSession browser = signIn(newSubject(), newEmail());

        assertThat(browser.landing()).isEqualTo(URI.create("/?signin=not-invited"));
        assertThat(browser.chain().get(2).headers().firstValue("Location")).hasValue("/?signin=not-invited");
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(output).contains("web sign-in refused: not invited").doesNotContain("web sign-up");
    }

    @Test
    void theSignUpsAddressAnswersAsAnAddressThatDoesNotExist() {
        WebSession signedOut = WebSession.signedOut(port);
        WebSession signedIn = signedIn().session();

        for (WebSession browser : List.of(signedOut, signedIn)) {
            for (String method : List.of("GET", "POST", "PUT", "DELETE")) {
                HttpResponse<String> signUp = method.equals("GET") ? browser.get(SignUpController.PATH)
                        : browser.send(method, SignUpController.PATH, "{}");
                HttpResponse<String> unknown = method.equals("GET") ? browser.get("/api/v1/no-such-address")
                        : browser.send(method, "/api/v1/no-such-address", "{}");
                assertThat(signUp.statusCode()).as(method).isEqualTo(unknown.statusCode());
                assertThat(signUp.body()).as(method).isEqualTo(unknown.body());
                assertThat(headers(signUp)).as(method).isEqualTo(headers(unknown));
            }
        }
    }

    @Test
    void theTwoPagesAreRefusedLikeAnyUnknownPage() {
        WebSession browser = WebSession.signedOut(port);
        HttpResponse<String> unknown = browser.get("/no-such-page");

        for (String page : List.of("/signup", "/welcome")) {
            HttpResponse<String> answer = browser.get(page);
            assertThat(answer.statusCode()).as(page).isEqualTo(404).isEqualTo(unknown.statusCode());
            assertThat(answer.body()).as(page).isEqualTo(unknown.body());
        }
    }

    @Test
    void theControllerDoesNotExist() {
        assertThat(context.getBeansOfType(SignUpController.class)).isEmpty();
        assertThat(context.getBean(SignUpSwitch.class).on()).isFalse();
    }

    /**
     * The answer's headers but those that differ from one answer to the next: the date, the cookies' values, and
     * whether Tomcat keeps the connection open after a body it did not read.
     */
    private static Map<String, List<String>> headers(HttpResponse<String> response) {
        Map<String, List<String>> headers = new TreeMap<>(response.headers().map());
        headers.remove("date");
        headers.remove("set-cookie");
        headers.remove("connection");
        return headers;
    }
}
