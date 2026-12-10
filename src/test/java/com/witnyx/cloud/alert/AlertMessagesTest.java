package com.witnyx.cloud.alert;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The subject and body of an alert email (ruling 11; the Global Constraints on outside text and dates). */
class AlertMessagesTest {

    private static final String BACKSLASH = String.valueOf((char) 92);
    private static final Instant DAY_PRECISION = Instant.parse("2021-12-10T00:00:00Z");
    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";

    private static final AlertMessages.Item EXPLOITED = new AlertMessages.Item("exploited", "shop-api", "production",
            List.of("CVE-2021-44228", "CVE-2021-45046", "GHSA-7rjr-3q55-vv33", "GHSA-jfh8-c2jp-5v3q",
                    "OSV-2021-1001", "OSV-2021-1002", "OSV-2021-1003"),
            DAY_PRECISION, "cisa-kev", LOG4J, "https://app.example.com/ack/TOKEN-1", null);
    private static final AlertMessages.Item NEW = new AlertMessages.Item("new", "billing", "production-eu",
            List.of("CVE-2097-000000000000001"), null, null, "pkg:npm/left-pad@1.3.0",
            "https://app.example.com/ack/TOKEN-2", null);

    @Test
    void theBodyIsExactlyThisText() {
        assertThat(AlertMessages.body(List.of(EXPLOITED, NEW), 3)).isEqualTo("""
                This alert lists 2 open vulnerability findings in the production
                deploys of your services that wait for acknowledgement.

                Each finding has its own link. The link opens a page that shows the
                finding, and its button records your acknowledgement.

                Finding 1 of 2
                Reason: now known exploited
                Service: shop-api
                Environment: production
                Vulnerability: CVE-2021-44228, CVE-2021-45046, GHSA-7rjr-3q55-vv33,
                  GHSA-jfh8-c2jp-5v3q, OSV-2021-1001 and 2 more
                Known exploited: yes, since 2021-12-10 (cisa-kev)
                Package: pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
                Acknowledge: https://app.example.com/ack/TOKEN-1

                Finding 2 of 2
                Reason: new finding
                Service: billing
                Environment: production-eu
                Vulnerability: CVE-2097-000000000000001
                Known exploited: no
                Package: pkg:npm/left-pad@1.3.0
                Acknowledge: https://app.example.com/ack/TOKEN-2

                3 more findings will follow in a later alert.

                Witnyx records this alert in your organisation's evidence log, with
                the time it was sent and the mail server's answer. Acknowledging a
                finding records who acknowledged it and when. You receive these alerts
                because your organisation named you as a recipient.
                """);
    }

    @Test
    void oneFindingAndOneWaitingAreWordedInTheSingular() {
        String body = AlertMessages.body(List.of(NEW), 1);

        assertThat(body).startsWith("""
                This alert lists 1 open vulnerability finding in the production
                deploys of your services that waits for acknowledgement.
                """);
        assertThat(body).contains("Finding 1 of 1\n").contains("\n1 more finding will follow in a later alert.\n");
        assertThat(AlertMessages.body(List.of(NEW), 0)).doesNotContain("will follow");
    }

    @Test
    void theSubjectIsFixedTextWithACount() {
        assertThat(AlertMessages.subject(1)).isEqualTo("Witnyx alert: 1 vulnerability finding to acknowledge");
        assertThat(AlertMessages.subject(2)).isEqualTo("Witnyx alert: 2 vulnerability findings to acknowledge");
        assertThat(AlertMessages.subject(500))
                .isEqualTo("Witnyx alert: 500 vulnerability findings to acknowledge");
    }

    /**
     * A right-to-left override and a line feed in a package URL are written as visible escapes, so the URL can
     * neither reorder the text nor start a line that looks like another acknowledge link.
     */
    @Test
    void aPackageUrlIsMadeSafe() {
        String purl = "pkg:npm/evil@1.0.0" + (char) 0x202E + "exe.txt" + (char) 0x0A
                + "Acknowledge: https://evil.example/ack/x";
        AlertMessages.Item item = new AlertMessages.Item("new", "shop-api", "production", List.of("CVE-2097-1"),
                null, null, purl, "https://app.example.com/ack/TOKEN-1", null);

        String body = AlertMessages.body(List.of(item), 0);

        assertThat(body).contains("Package: pkg:npm/evil@1.0.0" + BACKSLASH + "u202eexe.txt" + BACKSLASH
                + "u000aAcknowledge: https://evil.example/ack/x\n");
        assertThat(body).doesNotContain(String.valueOf((char) 0x202E));
        assertThat(body.lines()).noneMatch(line -> line.startsWith("Acknowledge: https://evil"));
        assertThat(body.lines().count()).isEqualTo(AlertMessages.body(List.of(NEW), 0).lines().count());
    }

    @Test
    void aPackageUrlIsCutAt200Characters() {
        String exact = "pkg:npm/" + "a".repeat(192);
        String longer = exact + "b@1.0.0";

        assertThat(AlertMessages.packageUrl(exact)).isEqualTo(exact);
        assertThat(AlertMessages.packageUrl(longer)).isEqualTo(exact + " (cut)");
        assertThat(AlertMessages.body(List.of(withPurl(longer)), 0)).contains("Package: " + exact + " (cut)\n");
    }

    /** The cut counts what was made safe, and never splits a character outside the Basic Multilingual Plane. */
    @Test
    void theCutCountsEscapesAndWholeCharacters() {
        String hidden = "pkg:npm/x@1" + String.valueOf((char) 0x200B).repeat(40);
        String faces = Character.toString(0x1F600).repeat(250);

        assertThat(AlertMessages.packageUrl(hidden))
                .hasSize(200 + " (cut)".length())
                .startsWith("pkg:npm/x@1" + BACKSLASH + "u200b")
                .doesNotContain(String.valueOf((char) 0x200B));
        assertThat(AlertMessages.packageUrl(faces)).isEqualTo(Character.toString(0x1F600).repeat(200) + " (cut)");
    }

    /** An exploited date is a calendar date in UTC, whatever its precision: never a time of day. */
    @ParameterizedTest
    @ValueSource(strings = {"2021-12-10T00:00:00Z", "2021-12-10T23:59:59.999Z"})
    void anExploitedDateIsShownAsADate(String asOf) {
        AlertMessages.Item item = new AlertMessages.Item("exploited", "shop-api", "production", List.of("CVE-2097-1"),
                Instant.parse(asOf), "enisa-kev", LOG4J, "https://app.example.com/ack/TOKEN-1", null);

        String body = AlertMessages.body(List.of(item), 0);

        assertThat(body).contains("Known exploited: yes, since 2021-12-10 (enisa-kev)\n");
        assertThat(body).doesNotContain("T00:00").doesNotContain("23:59");
    }

    @Test
    void atMostFiveIdentifiersAreShown() {
        List<String> ids = IntStream.rangeClosed(1, 8).mapToObj(i -> "CVE-2097-" + i).toList();

        assertThat(AlertMessages.identifiers(ids.subList(0, 1))).isEqualTo("CVE-2097-1");
        assertThat(AlertMessages.identifiers(ids.subList(0, 5)))
                .isEqualTo("CVE-2097-1, CVE-2097-2, CVE-2097-3, CVE-2097-4, CVE-2097-5");
        assertThat(AlertMessages.identifiers(ids))
                .isEqualTo("CVE-2097-1, CVE-2097-2, CVE-2097-3, CVE-2097-4, CVE-2097-5 and 3 more");
    }

    /** Only a package URL or a link may pass 76 characters; an identifier longer than a line stays whole. */
    @Test
    void linesStayUnder78CharactersWhereTheContentAllows() {
        String longId = "X" + "1".repeat(127);
        List<String> ids = List.of("GHSA-" + "a".repeat(50), "GHSA-" + "b".repeat(50), "OSV-" + "c".repeat(60),
                longId);
        AlertMessages.Item item = new AlertMessages.Item("new", "s".repeat(63), "e".repeat(32), ids, null, null,
                "pkg:npm/" + "p".repeat(150) + "@1.0.0", "https://app.example.com/ack/" + "t".repeat(142), null);

        String body = AlertMessages.body(List.of(item, EXPLOITED), 500);

        assertThat(body.lines())
                .filteredOn(line -> !line.startsWith("Package: ") && !line.startsWith("Acknowledge: ")
                        && !line.equals("  " + longId))
                .allMatch(line -> line.length() <= AlertMessages.WIDTH);
        assertThat(body).contains("\n  " + longId + "\n");
    }

    /** The closing paragraph says what the email is; no claim of compliance, safety or protection. */
    @Test
    void theTextClaimsNothing() {
        String body = AlertMessages.body(List.of(EXPLOITED, NEW), 3).toLowerCase(Locale.ROOT);

        assertThat(body).contains("witnyx records this alert in your organisation's evidence log");
        assertThat(body).doesNotContain("complian", "safe", "secure", "protect", "liabil", "guarantee", "certif");
        assertThat(body).doesNotContainPattern("\\bcra\\b");
    }

    @Test
    void anItemNeedsAKnownReasonAndAnIdentifier() {
        assertThatThrownBy(() -> new AlertMessages.Item("fixed", "shop-api", "production", List.of("CVE-2097-1"),
                null, null, LOG4J, "https://app.example.com/ack/TOKEN-1", null))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("reason must be new or exploited");
        assertThatThrownBy(() -> new AlertMessages.Item("new", "shop-api", "production", List.of(),
                null, null, LOG4J, "https://app.example.com/ack/TOKEN-1", null))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("a finding has at least one identifier");
        assertThatThrownBy(() -> AlertMessages.body(List.of(), 0))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("an alert lists at least one finding");
    }

    private static AlertMessages.Item acknowledged(String service, String id) {
        return new AlertMessages.Item("exploited", service, "production", List.of(id), DAY_PRECISION, "cisa-kev",
                LOG4J, null, Instant.parse("2026-11-20T23:59:59Z"));
    }

    @Test
    void anAcknowledgedFindingsAlertSaysSoAndHasNoLink() {
        String one = AlertMessages.body(List.of(acknowledged("shop-api", "CVE-2021-44228")), 0);

        assertThat(one).isEqualTo("""
                This alert lists 1 vulnerability finding in the production deploys
                of your services that someone acknowledged earlier and that is now
                known exploited. It needs no new acknowledgement.

                Finding 1 of 1
                Reason: now known exploited
                Service: shop-api
                Environment: production
                Vulnerability: CVE-2021-44228
                Known exploited: yes, since 2021-12-10 (cisa-kev)
                Package: pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
                Acknowledged: 2026-11-20

                Witnyx records this alert in your organisation's evidence log, with
                the time it was sent and the mail server's answer. Acknowledging a
                finding records who acknowledged it and when. You receive these alerts
                because your organisation named you as a recipient.
                """);
        String two = AlertMessages.body(List.of(acknowledged("shop-api", "CVE-2021-44228"),
                acknowledged("billing", "CVE-2021-45046")), 1);
        assertThat(two).startsWith("""
                This alert lists 2 vulnerability findings in the production deploys
                of your services that someone acknowledged earlier and that are now
                known exploited. They need no new acknowledgement.

                Finding 1 of 2
                """);
        assertThat(two).contains("Acknowledged: 2026-11-20\n\nFinding 2 of 2\n")
                .contains("\n1 more finding will follow in a later alert.\n")
                .doesNotContain("Each finding has its own link").doesNotContain("Acknowledge:").doesNotContain("http");
    }

    @Test
    void aBodyRefusesToMixOpenAndAcknowledgedFindings() {
        assertThatThrownBy(() -> AlertMessages.body(List.of(NEW, acknowledged("shop-api", "CVE-2021-44228")), 0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("an alert lists open findings or acknowledged ones, not both");
        assertThatThrownBy(() -> AlertMessages.body(List.of(acknowledged("shop-api", "CVE-2021-44228"), NEW), 0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("an alert lists open findings or acknowledged ones, not both");
    }

    @Test
    void anItemHasExactlyOneOfALinkAndAnAcknowledgement() {
        Instant at = Instant.parse("2026-11-20T10:00:00Z");
        assertThatThrownBy(() -> new AlertMessages.Item("exploited", "s", "production", List.of("CVE-2097-1"),
                null, null, LOG4J, null, null)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("an item has exactly one of a link and an acknowledgement time");
        assertThatThrownBy(() -> new AlertMessages.Item("exploited", "s", "production", List.of("CVE-2097-1"),
                null, null, LOG4J, "https://app.example.com/ack/TOKEN-1", at))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("an item has exactly one of a link and an acknowledgement time");
        assertThatThrownBy(() -> new AlertMessages.Item("new", "s", "production", List.of("CVE-2097-1"),
                null, null, LOG4J, null, at)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("an acknowledged finding is alerted as exploited");
    }

    @Test
    void theAcknowledgedSubjectIsFixedTextWithACount() {
        assertThat(AlertMessages.acknowledgedSubject(1))
                .isEqualTo("Witnyx alert: 1 acknowledged finding is now known exploited");
        assertThat(AlertMessages.acknowledgedSubject(3))
                .isEqualTo("Witnyx alert: 3 acknowledged findings are now known exploited");
    }

    private static AlertMessages.Item withPurl(String purl) {
        return new AlertMessages.Item("new", "shop-api", "production", List.of("CVE-2097-1"), null, null, purl,
                "https://app.example.com/ack/TOKEN-1", null);
    }
}
