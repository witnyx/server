package com.witnyx.cloud.summary;

import com.witnyx.cloud.dossier.CoverageGap;
import com.witnyx.cloud.dossier.Dossier;
import com.witnyx.cloud.dossier.SourceCoverage;
import com.witnyx.cloud.summary.MonthlySummary.Findings;
import com.witnyx.cloud.summary.MonthlySummary.Place;
import com.witnyx.cloud.summary.MonthlySummary.PlaceCount;
import com.witnyx.cloud.summary.MonthlySummary.Response;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * The subject and body of a monthly summary email (plan C5B2, rulings 6 and 7, amendments A7, A10 and A12; the
 * Global Constraints on outside text and claims).
 */
class SummaryTextTest {

    private static final String BACKSLASH = String.valueOf((char) 92);
    private static final UUID TENANT = UUID.fromString("6d1f0a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b");
    private static final UUID SHOP = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID BILLING = UUID.fromString("22222222-2222-4222-8222-222222222222");
    private static final YearMonth NOVEMBER = YearMonth.of(2026, 11);
    private static final Instant FROM = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant TO = Instant.parse("2026-12-01T00:00:00Z");
    private static final Instant MADE_AT = Instant.parse("2026-12-01T06:05:12.345Z");
    private static final URI WEB_APP = URI.create("https://app.example.com/");
    private static final URI PRIVACY = URI.create("https://app.example.com/legal/privacy");
    private static final Findings NO_FINDINGS = new Findings(0, 0, 0, 0, 0, 0, 0);
    private static final Response NO_RESPONSE = new Response(0, 0, null, 0, 0, 0);

    private static final MonthlySummary SUMMARY = new MonthlySummary(TENANT, "Acme Widgets Ltd", NOVEMBER, FROM, TO,
            MADE_AT,
            List.of(count(BILLING, "billing", "production", 1), count(SHOP, "shop-api", "production", 12),
                    count(SHOP, "shop-api", "staging", 3)),
            List.of(count(SHOP, "shop-api", "production", 2)),
            new Findings(4, 2, 1, 1, 1, 5, 1),
            new Response(6, 3, Duration.ofDays(2).plusHours(4).plusMinutes(10).plusSeconds(59), 3, 2, 1),
            List.of(count(SHOP, "shop-api", "production", 2)),
            List.of(new Place(BILLING, "billing", "production-eu"), new Place(SHOP, "shop-api", "production-eu")),
            List.of(
                    new SourceCoverage("cisa-kev", Instant.parse("2026-01-10T01:15:00Z"), 4L, 118, List.of(
                            gap("missed", "2026-11-03T01:15:00Z", "2026-11-03T13:15:00Z", null, 0, 0),
                            gap("unavailable", "2026-11-09T07:15:00Z", "2026-11-09T07:15:00Z", 900L, 0, 0),
                            gap("unavailable", "2026-11-10T07:15:00Z", "2026-11-10T07:15:00Z", 910L, 0, 0))),
                    new SourceCoverage("enisa-kev", Instant.parse("2026-01-10T01:15:00Z"), 5L, 120, List.of()),
                    new SourceCoverage("kev-history", Instant.parse("2026-01-10T02:50:00Z"), 6L, 1, List.of()),
                    new SourceCoverage("osv", Instant.parse("2026-01-10T02:50:00Z"), 7L, 30, List.of(
                            gap("partial", "2026-11-04T02:50:00Z", "2026-11-04T02:50:00Z", 920L, 5, 10),
                            gap("partial", "2026-11-05T02:50:00Z", "2026-11-05T02:50:00Z", 930L, 7, 30))),
                    new SourceCoverage("ghsa-history", null, null, 0, List.of()),
                    new SourceCoverage("euvd", Instant.parse("2026-01-10T02:50:00Z"), 8L, 4, List.of(
                            gap("invalid", "2026-11-06T02:50:00Z", "2026-11-06T02:50:00Z", 940L, 0, 0))),
                    new SourceCoverage("nvd", Instant.parse("2026-01-10T02:50:00Z"), 9L, 30, List.of())));

    private static final String CLOSING = """
            You receive this summary because you are on your organisation's list of
            recipients for it. To stop it, turn off "Email me the monthly summary" on
            the home page of the Witnyx web app, or ask the person who invited you to
            Witnyx.
            """;

    @Test
    void theBodyIsExactlyThisText() {
        assertThat(SummaryText.body(SUMMARY, WEB_APP, PRIVACY)).isEqualTo("""
                Witnyx monthly summary: November 2026
                Organisation: Acme Widgets Ltd

                This summary counts what Witnyx recorded in your organisation's evidence log
                from 2026-11-01 00:00 UTC up to 2026-12-01 00:00 UTC. The numbers are as the
                log stood at 2026-12-01 06:05 UTC, when the summary was made.

                Deploys recorded: 16
                  billing, production: 1
                  shop-api, production: 12
                  shop-api, staging: 3

                Releases recorded: 2
                  shop-api, production: 2

                Findings
                Opened: 4
                Closed as fixed: 2
                Closed as removed: 1
                Closed as not applicable: 1
                Marked not affected: 1
                Open at the end of the period: 5, of which 1 known exploited
                Each number counts findings. A finding is closed when the deploy that closed
                it was recorded. Not applicable: that deploy still ran the version the
                finding was opened on, which the ledger no longer read as affected. Known
                exploited: the finding was opened as exploited, or cisa-kev or enisa-kev
                listed it as exploited before the end of the period, as the ledger stood
                when the summary was made.

                Response
                Alert emails accepted by the mail server: 6
                Acknowledgements recorded: 3
                Median time to fix: 2 d 4 h 10 min, from 3 findings closed
                The time to fix runs from the first accepted alert email (2 findings), or
                from the opening when no alert email was accepted (1 finding), to the deploy
                that closed the finding. Findings marked not affected, and those closed as
                not applicable, are left out.

                Failed uploads your CI reported: 2
                  shop-api, production: 2

                Production environments without a deploy
                For each service with a deploy recorded by the end of the period, each
                production environment with no deploy recorded in November 2026. A release
                is not a deploy.
                  billing, production-eu: no deploy recorded in November 2026
                  shop-api, production-eu: no deploy recorded in November 2026

                Source coverage
                For each vulnerability source: its snapshots in the period that count, and
                its gaps.
                  cisa-kev: 118 snapshots; gaps: 1 missed, 2 unavailable
                  enisa-kev: 120 snapshots; no gaps
                  kev-history: 1 snapshot; no gaps
                  osv: 30 snapshots; gaps: 2 partial (12 failed, 40 not asked)
                  ghsa-history: 0 snapshots; no gaps
                  euvd: 4 snapshots; gaps: 1 invalid
                  nvd: 30 snapshots; no gaps
                A snapshot counts when it validated, fully or in part. missed (cisa-kev and
                enisa-kev only): no snapshot that counts for longer than 8 hours. The other
                sources record a run only on days they had something to ask, so a day
                without a run shows nothing either way. unavailable: the source could not be
                read. partial: a run that failed some items or did not ask some. invalid: a
                run whose snapshot did not validate.

                This record shows events as received and observed by the service. It is not
                legal advice, and it does not show that a product was free of defects.

                You receive this summary because you are on your organisation's list of
                recipients for it. To stop it, turn off "Email me the monthly summary" on
                the home page of the Witnyx web app, or ask the person who invited you to
                Witnyx.

                Web app: https://app.example.com/
                Privacy notice: https://app.example.com/legal/privacy
                """);
    }

    /** Amendment A12: each link only when the caller passes it; how to stop the summary is always there. */
    @Test
    void theLinksAppearOnlyWhenTheCallerPassesThem() {
        assertThat(SummaryText.body(SUMMARY, null, null)).endsWith("\n\n" + CLOSING)
                .doesNotContain("Web app:").doesNotContain("Privacy notice:");
        assertThat(SummaryText.body(SUMMARY, WEB_APP, null))
                .endsWith("\n\n" + CLOSING + "\nWeb app: https://app.example.com/\n")
                .doesNotContain("Privacy notice:");
    }

    /** Ruling 7 and amendment A10: the month in English, whatever the JVM's locale; nothing from the customer. */
    @Test
    void theSubjectIsFixedTextAndTheMonthInEnglish() {
        Locale before = Locale.getDefault();
        try {
            Locale.setDefault(Locale.FRENCH);

            assertThat(SummaryText.subject(NOVEMBER)).isEqualTo("Witnyx monthly summary: November 2026");
            assertThat(SummaryText.subject(YearMonth.of(2027, 3))).isEqualTo("Witnyx monthly summary: March 2027");
            assertThat(SummaryText.body(empty(YearMonth.of(2027, 3)), null, null))
                    .startsWith("Witnyx monthly summary: March 2027\n");
        } finally {
            Locale.setDefault(before);
        }
    }

    @Test
    void aMonthWithNothingRecordedSaysNoneAndThatNoFindingWasClosed() {
        String body = SummaryText.body(empty(NOVEMBER), null, null);

        assertThat(body).contains("\nDeploys recorded: 0\n  none\n")
                .contains("\nReleases recorded: 0\n  none\n")
                .contains("\nFailed uploads your CI reported: 0\n  none\n")
                .contains("\nOpen at the end of the period: 0, of which 0 known exploited\n")
                .contains("\nMedian time to fix: no finding was closed in November 2026\n")
                .contains("A release\nis not a deploy.\n  none\n")
                .contains("its gaps.\n  none recorded\n")
                .doesNotContain("The time to fix runs");
    }

    /**
     * Review rulings R10 and R11: with findings closed but each marked not affected first, there is no median, and
     * the text says why; the month is named, never "this month".
     */
    @Test
    void whenEachFindingClosedWasMarkedNotAffectedTheTextSaysSo() {
        MonthlySummary summary = new MonthlySummary(TENANT, "Acme", NOVEMBER, FROM, TO, MADE_AT, List.of(),
                List.of(), new Findings(0, 1, 2, 0, 0, 0, 0), NO_RESPONSE, List.of(), List.of(), List.of());

        String body = SummaryText.body(summary, null, null);

        assertThat(body).contains("\nMedian time to fix: none, as each finding closed was marked not affected\n")
                .doesNotContain("The time to fix runs");
        assertThat(SummaryText.body(empty(YearMonth.of(2026, 9)), null, null))
                .contains("\nMedian time to fix: no finding was closed in September 2026\n");
        assertThat(body).doesNotContain("this month");
        assertThat(SummaryText.body(SUMMARY, WEB_APP, PRIVACY)).doesNotContain("this month");
    }

    /** A finding closed as not applicable was never fixed, so it leaves no time to fix either (issue #16). */
    @Test
    void whenEachFindingClosedWasMarkedNotAffectedOrNotApplicableTheTextSaysSo() {
        MonthlySummary summary = new MonthlySummary(TENANT, "Acme", NOVEMBER, FROM, TO, MADE_AT, List.of(),
                List.of(), new Findings(0, 0, 0, 2, 0, 0, 0), NO_RESPONSE, List.of(), List.of(), List.of());

        assertThat(SummaryText.body(summary, null, null)).contains("\nClosed as not applicable: 2\n")
                .contains("\nMedian time to fix: none, as each finding closed was marked not affected or\n"
                        + "  closed as not applicable\n");
    }

    /** Ruling 6: whole minutes, rounded down. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "PT0S | 0 min",
        "PT59.999S | 0 min",
        "PT10M59S | 10 min",
        "PT59M | 59 min",
        "PT1H | 1 h 0 min",
        "PT4H10M | 4 h 10 min",
        "PT23H59M59S | 23 h 59 min",
        "PT24H | 1 d 0 h 0 min",
        "P2DT4H10M59.999S | 2 d 4 h 10 min",
        "P400DT1M | 400 d 0 h 1 min"})
    void aDurationIsShownInWholeMinutesRoundedDown(String duration, String shown) {
        assertThat(SummaryText.duration(Duration.parse(duration))).isEqualTo(shown);
    }

    @Test
    void aNegativeDurationIsRefused() {
        assertThatIllegalArgumentException().isThrownBy(() -> SummaryText.duration(Duration.ofMillis(-1)))
                .withMessage("a duration must not be negative");
    }

    /**
     * A right-to-left override and a line feed in a name are written as visible escapes, so a name can neither
     * reorder the text nor start a line; a name that wraps continues indented, so it never looks like a link line.
     */
    @Test
    void namesAreMadeSafeAndCannotStartALine() {
        String hostile = "Evil" + (char) 0x202E + "Corp" + (char) 0x0A + "Privacy notice: https://evil.example/a";
        String service = "shop" + (char) 0x0A + "Web app: https://evil.example/c";
        String wrapping = "Northwind Traders of the Greater Region and Its Partners Privacy notice: "
                + "https://evil.example/b";

        String body = SummaryText.body(new MonthlySummary(TENANT, hostile, NOVEMBER, FROM, TO, MADE_AT,
                List.of(count(SHOP, service, "production", 1)), List.of(), NO_FINDINGS, NO_RESPONSE, List.of(),
                List.of(), List.of()), WEB_APP, PRIVACY);
        String wrapped = SummaryText.body(new MonthlySummary(TENANT, wrapping, NOVEMBER, FROM, TO, MADE_AT,
                List.of(), List.of(), NO_FINDINGS, NO_RESPONSE, List.of(), List.of(), List.of()), WEB_APP, PRIVACY);

        assertThat(body).contains("\nOrganisation: Evil" + BACKSLASH + "u202eCorp" + BACKSLASH
                + "u000aPrivacy notice: https://evil.example/a\n")
                .contains("\n  shop" + BACKSLASH + "u000aWeb app: https://evil.example/c, production: 1\n")
                .doesNotContain(String.valueOf((char) 0x202E));
        assertThat(wrapped).contains("\nOrganisation: Northwind Traders of the Greater Region and Its Partners\n"
                + "  Privacy notice: https://evil.example/b\n");
        for (String text : List.of(body, wrapped)) {
            assertThat(text.lines())
                    .filteredOn(line -> line.startsWith("Privacy notice: ") || line.startsWith("Web app: "))
                    .containsExactly("Web app: https://app.example.com/",
                            "Privacy notice: https://app.example.com/legal/privacy");
        }
    }

    /** The cut counts what was made safe, and never splits a character outside the Basic Multilingual Plane. */
    @Test
    void namesAreCutAt100Characters() {
        String exact = "a".repeat(100);
        String hidden = "x" + String.valueOf((char) 0x200B).repeat(40);
        String faces = Character.toString(0x1F600).repeat(150);

        assertThat(SummaryText.outside(exact)).isEqualTo(exact);
        assertThat(SummaryText.outside(exact + "b")).isEqualTo(exact + " (cut)");
        assertThat(SummaryText.outside(hidden)).hasSize(100 + " (cut)".length())
                .startsWith("x" + BACKSLASH + "u200b").doesNotContain(String.valueOf((char) 0x200B));
        assertThat(SummaryText.outside(faces)).isEqualTo(Character.toString(0x1F600).repeat(100) + " (cut)");
        MonthlySummary summary = new MonthlySummary(TENANT, exact + "b", NOVEMBER, FROM, TO, MADE_AT, List.of(),
                List.of(), NO_FINDINGS, NO_RESPONSE, List.of(), List.of(new Place(SHOP, exact + "c", "production")),
                List.of());
        assertThat(SummaryText.body(summary, null, null)).contains("\n  " + exact + "\n  (cut)\n")
                .contains("\n  " + exact + "\n    (cut), production: no deploy recorded in November 2026\n");
    }

    /** Ruling 7: at most 50 services and environments per section; the rest are counted, and the total is whole. */
    @Test
    void atMost50PlacesAreListedPerSectionAndTheRestCounted() {
        List<PlaceCount> deploys = new ArrayList<>();
        List<Place> quiet = new ArrayList<>();
        for (int i = 0; i < 60; i++) {
            deploys.add(count(UUID.randomUUID(), "service-%02d".formatted(i), "production", 2));
        }
        for (int i = 0; i < 51; i++) {
            quiet.add(new Place(UUID.randomUUID(), "service-%02d".formatted(i), "production-eu"));
        }
        MonthlySummary summary = new MonthlySummary(TENANT, "Acme", NOVEMBER, FROM, TO, MADE_AT, deploys, List.of(),
                NO_FINDINGS, NO_RESPONSE, List.of(), quiet, List.of());

        String body = SummaryText.body(summary, null, null);

        assertThat(body).contains("\nDeploys recorded: 120\n")
                .contains("\n  service-49, production: 2\n  and 10 more\n")
                .doesNotContain("service-50, production:")
                .contains("\n  service-49, production-eu: no deploy recorded in November 2026\n  and 1 more\n")
                .doesNotContain("service-50, production-eu");
    }

    /** Only a link, or a name too long for a line, may pass 76 characters. */
    @Test
    void linesStayWithin76CharactersWhereTheContentAllows() {
        String service = "s".repeat(63);
        String environment = "e".repeat(32);
        MonthlySummary longest = new MonthlySummary(TENANT, "Acme Widgets Ltd " + "w".repeat(80), NOVEMBER, FROM,
                TO, MADE_AT, List.of(count(SHOP, service, environment, 1_000_000)), List.of(), SUMMARY.findings(),
                SUMMARY.response(), List.of(count(SHOP, service, environment, 1)),
                List.of(new Place(SHOP, service, environment)), SUMMARY.coverage());
        URI link = URI.create("https://app.example.com/" + "p".repeat(80));

        for (MonthlySummary summary : List.of(SUMMARY, longest)) {
            assertThat(SummaryText.body(summary, link, link).lines())
                    .filteredOn(line -> !line.startsWith("Web app: ") && !line.startsWith("Privacy notice: ")
                            && !line.equals("  " + "w".repeat(80)))
                    .allMatch(line -> line.length() <= SummaryText.WIDTH);
        }
    }

    /**
     * Ruling 7 and amendment A7: the dossier's statement word for word, no claim of compliance, safety or protection,
     * no person and no email address, and the environments without a deploy are never called a gap.
     */
    @Test
    void theTextCarriesTheStatementAndClaimsNothing() {
        String body = SummaryText.body(SUMMARY, WEB_APP, PRIVACY);

        assertThat(body.replace('\n', ' ')).contains(Dossier.STATEMENT);
        assertThat(body.toLowerCase(Locale.ROOT))
                .doesNotContain("complian", "safe", "secure", "protect", "liabil", "guarantee", "certif")
                .doesNotContainPattern("\\bcra\\b");
        assertThat(body).doesNotContain("@");
        assertThat(body.substring(body.indexOf("Production environments without a deploy"),
                body.indexOf("Source coverage"))).doesNotContainIgnoringCase("gap");
        assertThat(SummaryText.subject(NOVEMBER)).doesNotContain("Acme");
    }

    private static MonthlySummary empty(YearMonth month) {
        return new MonthlySummary(TENANT, "Acme", month, MonthlySummaries.start(month), MonthlySummaries.end(month),
                MonthlySummaries.end(month), List.of(), List.of(), NO_FINDINGS, NO_RESPONSE, List.of(), List.of(),
                List.of());
    }

    private static PlaceCount count(UUID service, String name, String environment, int count) {
        return new PlaceCount(new Place(service, name, environment), count);
    }

    private static CoverageGap gap(String kind, String from, String to, Long seq, long failed, long notAsked) {
        return new CoverageGap(kind, Instant.parse(from), Instant.parse(to), seq, failed, notAsked);
    }
}
