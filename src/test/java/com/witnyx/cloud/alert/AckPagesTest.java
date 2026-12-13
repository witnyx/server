package com.witnyx.cloud.alert;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** The fixed acknowledge pages (ruling 14): wording, escaping and headers, without a server. */
class AckPagesTest {

    private static final AckView OPEN =
            new AckView("shop-api", "production", List.of("CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"), true, false);

    @Test
    void escapeReplacesTheFiveCharactersAndNothingElse() {
        assertThat(AckPages.escape("&<>\"'")).isEqualTo("&amp;&lt;&gt;&quot;&#39;");
        assertThat(AckPages.escape("&amp;")).isEqualTo("&amp;amp;");
        assertThat(AckPages.escape("shop-api production CVE-2021-44228 Grüße")).isEqualTo(
                "shop-api production CVE-2021-44228 Grüße");
    }

    /** Values that would break out of their element or attribute come out as text, every one of them. */
    @Test
    void everyValueOnThePageIsEscaped() {
        AckView hostile = new AckView("<script>alert('s')</script>", "prod\"><img src=x onerror=alert(1)>",
                List.of("<b>CVE</b>", "a&b'c\""), true, false);

        String body = AckPages.confirmation(hostile).getBody();

        assertThat(body)
                .contains("<dd>&lt;script&gt;alert(&#39;s&#39;)&lt;/script&gt;</dd>")
                .contains("<dd>prod&quot;&gt;&lt;img src=x onerror=alert(1)&gt;</dd>")
                .contains("<li>&lt;b&gt;CVE&lt;/b&gt;</li>")
                .contains("<li>a&amp;b&#39;c&quot;</li>")
                .doesNotContain("<script", "<img", "<b>", "'s'", "a&b");
    }

    /** The whole page for an open finding, so any change to the template shows here. */
    @Test
    void anOpenFindingShowsItsDetailsAndTheButton() {
        ResponseEntity<String> page = AckPages.confirmation(OPEN);

        assertThat(page.getStatusCode().value()).isEqualTo(200);
        assertThat(page.getBody()).isEqualTo("""
                <!DOCTYPE html>
                <html lang="en">
                <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <meta name="referrer" content="no-referrer">
                <title>Acknowledge this finding - Witnyx</title>
                </head>
                <body>
                <h1>Acknowledge this finding</h1>
                <p>An alert email named this finding. Acknowledging it records in the evidence log that you have \
                seen it, and when.</p>
                <dl>
                <dt>Service</dt>
                <dd>shop-api</dd>
                <dt>Environment</dt>
                <dd>production</dd>
                <dt>Vulnerability</dt>
                <dd><ul>
                <li>CVE-2021-44228</li>
                <li>GHSA-jfh8-c2jp-5v3q</li>
                </ul></dd>
                <dt>State</dt>
                <dd>open, not acknowledged</dd>
                </dl>
                <form method="post">
                <button type="submit">Acknowledge</button>
                </form>
                </body>
                </html>
                """);
    }

    @ParameterizedTest
    @MethodSource("findingsWithoutButton")
    void aFindingThatCannotBeAcknowledgedHasNoButton(AckView view, String title, String state) {
        String body = AckPages.confirmation(view).getBody();

        assertThat(body).contains("<h1>" + title + "</h1>", "<dd>" + state + "</dd>", "<dd>shop-api</dd>")
                .doesNotContain("<form", "<button");
    }

    static Stream<Arguments> findingsWithoutButton() {
        return Stream.of(
                Arguments.of(view(true, true), "Already acknowledged", "open, acknowledged"),
                Arguments.of(view(false, false), "Finding closed", "closed, not acknowledged"),
                Arguments.of(view(false, true), "Already acknowledged", "closed, acknowledged"));
    }

    /** Each page's status, title and sentence are fixed text. */
    @ParameterizedTest
    @MethodSource("pages")
    void everyPageHasItsFixedWording(Supplier<ResponseEntity<String>> page, int status, String title,
                                     String sentence) {
        ResponseEntity<String> answer = page.get();

        assertThat(answer.getStatusCode().value()).isEqualTo(status);
        assertThat(answer.getBody())
                .startsWith("<!DOCTYPE html>\n")
                .contains("<title>" + title + " - Witnyx</title>", "<h1>" + title + "</h1>",
                        "<p>" + sentence + "</p>")
                .endsWith("</html>\n");
    }

    static Stream<Arguments> pages() {
        return Stream.of(
                page("acknowledged", () -> AckPages.outcome(AckOutcome.ACKNOWLEDGED), 200,
                        "Acknowledgement recorded",
                        "Your acknowledgement of this finding is recorded in the evidence log."),
                page("already acknowledged", () -> AckPages.outcome(AckOutcome.ALREADY_ACKNOWLEDGED), 200,
                        "Already acknowledged",
                        "Someone had already acknowledged this finding. Nothing new was recorded."),
                page("closed", () -> AckPages.outcome(AckOutcome.CLOSED), 200, "Finding closed",
                        "A later deploy closed this finding: it was fixed, its component was removed, or it no "
                                + "longer applies. Nothing was recorded."),
                page("gone", () -> AckPages.outcome(AckOutcome.GONE), 410, "Link no longer works",
                        "The finding, or the person this link was sent to, is no longer on record. "
                                + "Nothing was recorded."),
                page("expired", AckPages::expired, 410, "Link expired",
                        "This acknowledge link has expired. Nothing was recorded."),
                page("invalid", AckPages::invalid, 404, "Link not valid",
                        "This acknowledge link is not valid. Check that the whole link from the email was used. "
                                + "Nothing was recorded."),
                page("another method", AckPages::notAllowed, 405, "Method not allowed",
                        "Open this link in a web browser. Nothing was recorded."),
                page("a failure", AckPages::failed, 500, "Something went wrong",
                        "The request could not be completed. Open the link again later to see the finding's state."));
    }

    @ParameterizedTest
    @MethodSource("everyPage")
    void everyPageCarriesTheFiveHeaders(Supplier<ResponseEntity<String>> page) {
        HttpHeaders headers = page.get().getHeaders();

        assertThat(headers.getContentType()).isEqualTo(MediaType.parseMediaType("text/html; charset=UTF-8"));
        assertThat(headers.get("Content-Security-Policy"))
                .containsExactly("default-src 'none'; form-action 'self'; frame-ancestors 'none'");
        assertThat(headers.get(HttpHeaders.CACHE_CONTROL)).containsExactly("no-store");
        assertThat(headers.get("X-Content-Type-Options")).containsExactly("nosniff");
        assertThat(headers.get("Referrer-Policy")).containsExactly("no-referrer");
    }

    @Test
    void anotherMethodNamesTheAllowedOnes() {
        assertThat(AckPages.notAllowed().getHeaders().get(HttpHeaders.ALLOW)).containsExactly("GET, HEAD, POST");
    }

    /** No script, no style, no link out, and no claim of compliance, safety or protection. */
    @ParameterizedTest
    @MethodSource("everyPage")
    void noPageHasScriptsLinksOrClaims(Supplier<ResponseEntity<String>> page) {
        String body = page.get().getBody();
        String lower = body.toLowerCase(Locale.ROOT);

        assertThat(lower).doesNotContain("<script", "<style", "style=", "<link", "<a ", "<img", "action=", "http");
        assertThat(lower).doesNotContain("complian", "safe", "protect", "liabil", "secure", "guarantee");
        assertThat(body).doesNotContain("CRA");
    }

    static Stream<Arguments> everyPage() {
        return Stream.concat(
                Stream.of(view(true, false), view(true, true), view(false, false), view(false, true))
                        .map(view -> Arguments.of(Named.<Supplier<ResponseEntity<String>>>of(
                                "confirmation " + view.open() + " " + view.acknowledged(),
                                () -> AckPages.confirmation(view)))),
                pages().map(arguments -> Arguments.of(arguments.get()[0])));
    }

    private static AckView view(boolean open, boolean acknowledged) {
        return new AckView("shop-api", "production", List.of("CVE-2021-44228"), open, acknowledged);
    }

    private static Arguments page(String name, Supplier<ResponseEntity<String>> page, int status, String title,
                                  String sentence) {
        return Arguments.of(Named.of(name, page), status, title, sentence);
    }
}
