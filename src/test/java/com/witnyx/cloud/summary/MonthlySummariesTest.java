package com.witnyx.cloud.summary;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.dossier.CoverageGap;
import com.witnyx.cloud.dossier.SourceCoverage;
import com.witnyx.cloud.dossier.TenantHistory;
import com.witnyx.cloud.dossier.TenantHistoryReader;
import com.witnyx.cloud.dossier.TenantRef;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.cloud.summary.MonthlySummary.Findings;
import com.witnyx.cloud.summary.MonthlySummary.Place;
import com.witnyx.cloud.summary.MonthlySummary.PlaceCount;
import com.witnyx.cloud.summary.MonthlySummary.Response;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * {@link MonthlySummaries#summarise}: what a summary counts (plan C5B2, rulings 5 and 6, amendments A1 and A7), from
 * a chain built by hand and read by {@link TenantHistoryReader#of}. Each entry is written as {@code EvidenceLog.append}
 * writes it, with its writer's subject keys, and read back from that canonical text. The month is October 2026, and
 * the production environments are {@code production} and {@code production-eu}.
 */
class MonthlySummariesTest {

    private static final long CHAIN = 9;
    private static final UUID TENANT = UUID.fromString("6d1f0a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b");
    private static final TenantRef TENANT_REF = new TenantRef(TENANT, "Acme Widgets Ltd", CHAIN);
    private static final UUID SHOP = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID BILLING = UUID.fromString("22222222-2222-4222-8222-222222222222");
    private static final UUID SEARCH = UUID.fromString("33333333-3333-4333-8333-333333333333");
    private static final UUID LATE = UUID.fromString("44444444-4444-4444-8444-444444444444");
    private static final Map<UUID, String> SERVICE_NAMES =
            Map.of(SHOP, "shop-api", BILLING, "billing", SEARCH, "search", LATE, "late-comer");
    private static final String ANA = "user:a1a1a1a1-0000-4000-8000-000000000001";
    private static final YearMonth OCTOBER = YearMonth.of(2026, 10);
    private static final Instant FROM = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant TO = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant MADE_AT = Instant.parse("2026-11-01T06:05:00.250Z");
    private static final List<String> ENVIRONMENTS = List.of("production", "production-eu");
    private static final Duration MS = Duration.ofMillis(1);
    private static final DateTimeFormatter MILLIS =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    /** {@code days} days and {@code hours} hours into October. */
    private static Instant oct(int days, int hours) {
        return FROM.plus(Duration.ofDays(days)).plus(Duration.ofHours(hours));
    }

    @Test
    void theMonthRunsFromItsFirstDayToTheNextMonthsInUtcWhateverTheJvmsZone() {
        TimeZone before = TimeZone.getDefault();
        try {
            TimeZone.setDefault(TimeZone.getTimeZone("Asia/Amman"));

            assertThat(MonthlySummaries.start(OCTOBER)).isEqualTo(FROM);
            assertThat(MonthlySummaries.end(OCTOBER)).isEqualTo(TO);
            assertThat(MonthlySummaries.end(YearMonth.of(2026, 12))).isEqualTo(Instant.parse("2027-01-01T00:00:00Z"));
            assertThat(MonthlySummaries.start(YearMonth.of(2028, 2)).plus(Duration.ofDays(29)))
                    .isEqualTo(MonthlySummaries.end(YearMonth.of(2028, 2)));
        } finally {
            TimeZone.setDefault(before);
        }
    }

    /** The first instant of the month is in, the first instant of the next is out; releases are counted apart. */
    @Test
    void deploysAndReleasesRecordedInTheMonthAreCountedPerServiceAndEnvironment() {
        Chain chain = new Chain();
        chain.deploy(FROM.minus(MS), SHOP, "production", "deploy");
        chain.deploy(FROM, SHOP, "production", "deploy");
        chain.deploy(oct(3, 0), SHOP, "production", "deploy");
        chain.deploy(TO.minus(MS), SHOP, "staging", "deploy");
        chain.deploy(oct(4, 0), BILLING, "production", "deploy");
        chain.deploy(oct(5, 0), SHOP, "production", "release");
        chain.deploy(TO, SHOP, "production", "deploy");

        MonthlySummary summary = chain.summarise();

        assertThat(summary.deploys()).containsExactly(
                new PlaceCount(new Place(BILLING, "billing", "production"), 1),
                new PlaceCount(new Place(SHOP, "shop-api", "production"), 2),
                new PlaceCount(new Place(SHOP, "shop-api", "staging"), 1));
        assertThat(summary.releases()).containsExactly(
                new PlaceCount(new Place(SHOP, "shop-api", "production"), 1));
    }

    @Test
    void theSummaryHoldsTheTenantThePeriodAndTheCoverageAsTheCallerReadIt() {
        Chain chain = new Chain();
        List<SourceCoverage> coverage = List.of(
                new SourceCoverage("cisa-kev", FROM.minus(Duration.ofDays(40)), 12L, 124, List.of(
                        new CoverageGap("missed", oct(2, 0), oct(2, 9), null, 0, 0))),
                new SourceCoverage("osv", null, null, 0, List.of()));

        MonthlySummary summary = MonthlySummaries.summarise(chain.history(), OCTOBER, TO, MADE_AT, ENVIRONMENTS,
                finding -> null, coverage);

        assertThat(summary.tenant()).isEqualTo(TENANT);
        assertThat(summary.tenantName()).isEqualTo("Acme Widgets Ltd");
        assertThat(summary.month()).isEqualTo(OCTOBER);
        assertThat(summary.from()).isEqualTo(FROM);
        assertThat(summary.to()).isEqualTo(TO);
        assertThat(summary.madeAt()).isEqualTo(MADE_AT);
        assertThat(summary.coverage()).isEqualTo(coverage);
    }

    @Test
    void aMonthWithNothingRecordedCountsNothingAndHasNoMedian() {
        MonthlySummary summary = new Chain().summarise();

        assertThat(summary.deploys()).isEmpty();
        assertThat(summary.releases()).isEmpty();
        assertThat(summary.uploadFailures()).isEmpty();
        assertThat(summary.withoutDeploy()).isEmpty();
        assertThat(summary.findings()).isEqualTo(new Findings(0, 0, 0, 0, 0, 0, 0));
        assertThat(summary.response()).isEqualTo(new Response(0, 0, null, 0, 0, 0));
    }

    /**
     * A finding is closed at its closing deploy's own time, as in a dossier, even when the {@code fixed} entry came
     * after the month; a finding marked not affected in the month and marked again for a later deploy is one
     * finding.
     */
    @Test
    void findingsOpenedClosedAndMarkedInTheMonthAreCounted() {
        Chain chain = new Chain();
        UUID before = chain.deploy(oct(-3, 0), SHOP, "production", "deploy");
        UUID during = chain.deploy(oct(1, 0), SHOP, "production", "deploy");
        UUID fixedBefore = chain.opened(oct(-2, 0), before, "CVE-2026-0001");
        UUID removedInMonth = chain.opened(oct(2, 0), during, "CVE-2026-0002");
        UUID fixedLate = chain.opened(oct(2, 1), during, "CVE-2026-0003");
        UUID stillOpen = chain.opened(oct(2, 2), during, "CVE-2026-0004");
        UUID markedTwice = chain.opened(oct(2, 3), during, "CVE-2026-0005");
        UUID markedBefore = chain.opened(oct(-1, 0), before, "CVE-2026-0006");
        UUID closing = chain.deploy(oct(10, 0), SHOP, "production", "deploy");
        chain.close(EvidenceType.FIXED, oct(10, 1), fixedBefore, closing);
        chain.close(EvidenceType.REMOVED, oct(10, 1), removedInMonth, closing);
        chain.notAffected(oct(-1, 1), markedBefore, before);
        chain.notAffected(oct(11, 0), markedTwice, closing);
        chain.notAffected(oct(12, 0), markedTwice, chain.deploy(oct(12, 0), SHOP, "production", "deploy"));
        UUID lastDeploy = chain.deploy(TO.minus(MS), SHOP, "production", "deploy");
        chain.opened(TO, lastDeploy, "CVE-2026-0007");
        chain.close(EvidenceType.FIXED, TO.plus(Duration.ofMinutes(55)), fixedLate, lastDeploy);
        UUID afterMonth = chain.deploy(TO.plus(Duration.ofHours(2)), SHOP, "production", "deploy");
        chain.close(EvidenceType.FIXED, TO.plus(Duration.ofHours(3)), stillOpen, afterMonth);

        MonthlySummary summary = chain.summarise();

        // opened in October: removedInMonth, fixedLate, stillOpen, markedTwice; the one opened at TO is November's
        // open at the end: stillOpen (closed by a November deploy); markedBefore and markedTwice are not affected
        assertThat(summary.findings()).isEqualTo(new Findings(4, 2, 1, 0, 1, 1, 0));
    }

    /**
     * Review ruling R2: the radar records a standing decision again for each new latest production deploy whose
     * report keeps it, so a finding counts as marked not affected only in the month of its first entry.
     */
    @Test
    void aDecisionRecordedAgainForALaterDeployCountsOnlyInTheMonthOfItsFirstEntry() {
        Chain chain = new Chain();
        UUID september = chain.deploy(oct(-11, 0), SHOP, "production", "deploy");
        UUID finding = chain.opened(oct(-10, 0), september, "CVE-2026-0601");
        chain.notAffected(oct(-10, 1), finding, september);
        UUID october = chain.deploy(oct(5, 0), SHOP, "production", "deploy");
        chain.notAffected(oct(5, 1), finding, october);
        UUID november = chain.deploy(TO.plus(Duration.ofDays(3)), SHOP, "production", "deploy");
        chain.notAffected(TO.plus(Duration.ofDays(3)).plus(Duration.ofHours(1)), finding, november);

        assertThat(chain.summarise(YearMonth.of(2026, 9)).findings()).isEqualTo(new Findings(1, 0, 0, 0, 1, 0, 0));
        assertThat(chain.summarise(OCTOBER).findings()).isEqualTo(new Findings(0, 0, 0, 0, 0, 0, 0));
        assertThat(chain.summarise(YearMonth.of(2026, 11)).findings()).isEqualTo(new Findings(0, 0, 0, 0, 0, 0, 0));
    }

    /**
     * Amendment A1: known exploited as a dossier shows it, from the ledger's exploited sighting, counted when that
     * sighting is before the end; the ledger is asked only about the findings open at the end (here none was opened
     * as exploited).
     */
    @Test
    void anOpenFindingIsKnownExploitedWhenItsLedgerSightingIsBeforeTheEnd() {
        Chain chain = new Chain();
        UUID deploy = chain.deploy(oct(0, 1), SHOP, "production", "deploy");
        UUID justBefore = chain.opened(oct(1, 0), deploy, "CVE-2026-0101");
        UUID atTheEnd = chain.opened(oct(1, 1), deploy, "CVE-2026-0102");
        UUID noSighting = chain.opened(oct(1, 2), deploy, "CVE-2026-0103");
        UUID longAgo = chain.opened(oct(1, 3), deploy, "CVE-2026-0104");
        UUID closed = chain.opened(oct(1, 4), deploy, "CVE-2026-0105");
        chain.close(EvidenceType.FIXED, oct(20, 0), closed, chain.deploy(oct(20, 0), SHOP, "production", "deploy"));
        Map<UUID, Instant> sightings = new HashMap<>();
        sightings.put(justBefore, TO.minus(MS));
        sightings.put(atTheEnd, TO);
        sightings.put(longAgo, Instant.parse("2021-12-10T00:00:00Z"));
        sightings.put(closed, oct(1, 0));
        List<UUID> asked = new ArrayList<>();

        MonthlySummary summary = MonthlySummaries.summarise(chain.history(), OCTOBER, TO, MADE_AT, ENVIRONMENTS,
                finding -> {
                    asked.add(finding.finding());
                    return sightings.get(finding.finding());
                }, List.of());

        assertThat(summary.findings().open()).isEqualTo(4);
        assertThat(summary.findings().openKnownExploited()).isEqualTo(2);
        assertThat(asked).containsExactly(justBefore, atTheEnd, noSighting, longAgo);
    }

    /**
     * The controller's ruling on amendment A1: the {@code finding_opened} entry is the record itself, so a finding
     * opened as exploited is known exploited while it is open, even when the ledger has no exploited sighting.
     */
    @Test
    void anOpenFindingOpenedAsExploitedIsKnownExploitedWithoutALedgerSighting() {
        Chain chain = new Chain();
        UUID deploy = chain.deploy(oct(0, 1), SHOP, "production", "deploy");
        chain.opened(oct(1, 0), true, deploy, "CVE-2026-0201");

        MonthlySummary summary = chain.summarise();

        assertThat(summary.findings().open()).isEqualTo(1);
        assertThat(summary.findings().openKnownExploited()).isEqualTo(1);
    }

    /**
     * A finding opened as exploited counts only while it is open, and the ledger is not asked about it: a sighting
     * after the end changes nothing.
     */
    @Test
    void aFindingOpenedAsExploitedCountsWhileOpenWhateverTheLedgerSays() {
        Chain chain = new Chain();
        UUID deploy = chain.deploy(oct(0, 1), SHOP, "production", "deploy");
        chain.opened(oct(1, 0), true, deploy, "CVE-2026-0202");
        UUID fixed = chain.opened(oct(1, 1), true, deploy, "CVE-2026-0203");
        UUID marked = chain.opened(oct(1, 2), true, deploy, "CVE-2026-0204");
        UUID closing = chain.deploy(oct(9, 0), SHOP, "production", "deploy");
        chain.close(EvidenceType.FIXED, oct(9, 1), fixed, closing);
        chain.notAffected(oct(9, 2), marked, closing);
        List<UUID> asked = new ArrayList<>();

        MonthlySummary summary = MonthlySummaries.summarise(chain.history(), OCTOBER, TO, MADE_AT, ENVIRONMENTS,
                finding -> {
                    asked.add(finding.finding());
                    return TO.plus(Duration.ofDays(1));
                }, List.of());

        assertThat(summary.findings().open()).isEqualTo(1);
        assertThat(summary.findings().openKnownExploited()).isEqualTo(1);
        assertThat(asked).isEmpty();
    }

    /** An {@code alert_sent} entry is one email: it counts once however many findings it lists. */
    @Test
    void alertEmailsTheMailServerAcceptedAndAcknowledgementsInTheMonthAreCounted() {
        Chain chain = new Chain();
        UUID deploy = chain.deploy(oct(-5, 0), SHOP, "production", "deploy");
        UUID first = chain.opened(oct(-4, 0), deploy, "CVE-2026-0301");
        UUID second = chain.opened(oct(-4, 1), deploy, "CVE-2026-0302");
        UUID before = UUID.randomUUID();
        chain.alert(oct(-3, 0), before, "accepted", first, "new");
        UUID both = UUID.randomUUID();
        chain.alert(oct(1, 0), both, "accepted", first, "exploited", second, "new");
        chain.alert(oct(1, 1), UUID.randomUUID(), "refused", first, "new");
        chain.alert(oct(1, 2), UUID.randomUUID(), "failed", second, "new");
        UUID later = UUID.randomUUID();
        chain.alert(oct(2, 0), later, "accepted", second, "new");
        chain.alert(TO, UUID.randomUUID(), "accepted", second, "new");
        chain.ack(oct(-2, 0), first, before);
        chain.ack(oct(3, 0), second, both);

        Response response = chain.summarise().response();

        assertThat(response.alertsAccepted()).isEqualTo(2);
        assertThat(response.acknowledgements()).isEqualTo(1);
    }

    @Test
    void theMedianIsTheMiddleValueOrTheMeanOfTheTwoMiddleOnes() {
        Duration h = Duration.ofHours(1);

        assertThat(MonthlySummaries.median(List.of())).isNull();
        assertThat(MonthlySummaries.median(List.of(Duration.ofMinutes(5)))).isEqualTo(Duration.ofMinutes(5));
        assertThat(MonthlySummaries.median(List.of(h, h.multipliedBy(3), h.multipliedBy(2))))
                .isEqualTo(h.multipliedBy(2));
        assertThat(MonthlySummaries.median(List.of(h.multipliedBy(10), h, h.multipliedBy(4), h.multipliedBy(2))))
                .isEqualTo(h.multipliedBy(3));
        assertThat(MonthlySummaries.median(List.of(Duration.ofMinutes(1), Duration.ofMinutes(2))))
                .isEqualTo(Duration.ofSeconds(90));
    }

    /**
     * Ruling 6 and amendment A7: the median of the findings closed in the month, each measured from its first
     * accepted alert or, when none was accepted, from its opening; a finding closed before the month is left out.
     */
    @Test
    void theMedianTimeToFixIsTakenOverTheFindingsClosedInTheMonth() {
        Chain chain = new Chain();
        UUID deploy = chain.deploy(oct(-10, 0), SHOP, "production", "deploy");
        UUID earlier = chain.opened(oct(-9, 0), deploy, "CVE-2026-0401");
        UUID alerted = chain.opened(oct(-1, 0), deploy, "CVE-2026-0402");
        UUID unalerted = chain.opened(oct(1, 0), deploy, "CVE-2026-0403");
        UUID refusedOnly = chain.opened(oct(2, 0), deploy, "CVE-2026-0404");
        chain.close(EvidenceType.FIXED, oct(-5, 0), earlier, chain.deploy(oct(-5, 0), SHOP, "production", "deploy"));
        chain.alert(oct(0, 6), UUID.randomUUID(), "accepted", alerted, "new");
        chain.alert(oct(2, 1), UUID.randomUUID(), "refused", refusedOnly, "new");
        UUID closing = chain.deploy(oct(4, 6), SHOP, "production", "deploy");
        chain.close(EvidenceType.FIXED, oct(4, 7), alerted, closing);
        chain.close(EvidenceType.REMOVED, oct(4, 7), unalerted, closing);
        chain.close(EvidenceType.FIXED, oct(4, 7), refusedOnly, closing);

        Response response = chain.summarise().response();

        // alerted: 4 d from its alert; unalerted: 3 d 6 h from its opening; refusedOnly: 2 d 6 h from its opening
        assertThat(response.medianTimeToFix()).isEqualTo(Duration.ofDays(3).plusHours(6));
        assertThat(response.closed()).isEqualTo(3);
        assertThat(response.fromAlert()).isEqualTo(1);
        assertThat(response.fromOpening()).isEqualTo(2);
    }

    /**
     * Review ruling R10: a finding marked not affected before its close is left out of the median, since the
     * customer had decided it did not affect them, and still counts as closed. With only such findings closed there
     * is no median.
     */
    @Test
    void aFindingMarkedNotAffectedBeforeItsCloseIsLeftOutOfTheMedianButCountsAsClosed() {
        Chain chain = new Chain();
        UUID deploy = chain.deploy(oct(-40, 0), SHOP, "production", "deploy");
        UUID decided = chain.opened(oct(-39, 0), deploy, "CVE-2026-0501");
        chain.notAffected(oct(-39, 1), decided, deploy);
        UUID quick = chain.opened(oct(1, 0), deploy, "CVE-2026-0502");
        UUID closing = chain.deploy(oct(2, 0), SHOP, "production", "deploy");
        chain.close(EvidenceType.REMOVED, oct(2, 1), decided, closing);
        chain.close(EvidenceType.FIXED, oct(2, 1), quick, closing);

        MonthlySummary summary = chain.summarise();

        assertThat(summary.findings().fixed()).isEqualTo(1);
        assertThat(summary.findings().removed()).isEqualTo(1);
        assertThat(summary.response()).isEqualTo(new Response(0, 0, Duration.ofDays(1), 1, 0, 1));

        Chain onlyDecided = new Chain();
        UUID first = onlyDecided.deploy(oct(-40, 0), SHOP, "production", "deploy");
        UUID finding = onlyDecided.opened(oct(-39, 0), first, "CVE-2026-0503");
        onlyDecided.notAffected(oct(-39, 1), finding, first);
        onlyDecided.close(EvidenceType.REMOVED, oct(2, 1), finding,
                onlyDecided.deploy(oct(2, 0), SHOP, "production", "deploy"));

        assertThat(onlyDecided.summarise().findings().removed()).isEqualTo(1);
        assertThat(onlyDecided.summarise().response()).isEqualTo(new Response(0, 0, null, 0, 0, 0));
    }

    /**
     * A finding closed as not applicable counts as closed, apart from those fixed and removed, and is left out of the
     * median: it was never fixed (issue #16).
     */
    @Test
    void aFindingClosedAsNotApplicableCountsApartAndIsLeftOutOfTheMedian() {
        Chain chain = new Chain();
        UUID deploy = chain.deploy(oct(-40, 0), SHOP, "production", "deploy");
        UUID notApplicable = chain.opened(oct(-39, 0), deploy, "CVE-2026-0601");
        UUID quick = chain.opened(oct(1, 0), deploy, "CVE-2026-0602");
        UUID closing = chain.deploy(oct(2, 0), SHOP, "production", "deploy");
        chain.close(EvidenceType.NOT_APPLICABLE, oct(2, 1), notApplicable, closing);
        chain.close(EvidenceType.FIXED, oct(2, 1), quick, closing);

        MonthlySummary summary = chain.summarise();

        assertThat(summary.findings()).isEqualTo(new Findings(1, 1, 0, 1, 0, 0, 0));
        assertThat(summary.response()).isEqualTo(new Response(0, 0, Duration.ofDays(1), 1, 0, 1));
    }

    /** The CLI's reported failures are named by the service's deploy entries, which follow them in the chain. */
    @Test
    void uploadFailuresRecordedInTheMonthAreCountedPerServiceAndEnvironment() {
        Chain chain = new Chain();
        chain.gap(FROM.minus(MS), SHOP, "production");
        chain.gap(FROM, SHOP, "production");
        chain.gap(FROM, SHOP, "production");
        chain.gap(oct(6, 0), SHOP, "staging");
        chain.deploy(oct(6, 0), SHOP, "production", "deploy");
        chain.gap(oct(7, 0), BILLING, "production");
        chain.deploy(oct(7, 0), BILLING, "production", "release");
        chain.gap(TO, SHOP, "production");

        MonthlySummary summary = chain.summarise();

        assertThat(summary.uploadFailures()).containsExactly(
                new PlaceCount(new Place(BILLING, "billing", "production"), 1),
                new PlaceCount(new Place(SHOP, "shop-api", "production"), 2),
                new PlaceCount(new Place(SHOP, "shop-api", "staging"), 1));
    }

    /**
     * Ruling 5 and amendment A7: each production environment of each service with a deploy event before the end,
     * with no deploy event in the month. A release is not a deploy, and a service known only by releases or first
     * deployed after the month is not listed.
     */
    @Test
    void eachProductionEnvironmentWithNoDeployInTheMonthIsListed() {
        Chain chain = new Chain();
        chain.deploy(oct(-20, 0), SHOP, "production-eu", "deploy");
        chain.deploy(oct(5, 0), SHOP, "production", "deploy");
        chain.deploy(oct(6, 0), SHOP, "production-eu", "release");
        chain.deploy(oct(-20, 0), BILLING, "staging", "deploy");
        chain.deploy(oct(3, 0), SEARCH, "production", "release");
        chain.deploy(oct(3, 0), SEARCH, "production-eu", "release");
        chain.deploy(TO, LATE, "staging", "deploy");

        MonthlySummary summary = chain.summarise();

        assertThat(summary.withoutDeploy()).containsExactly(
                new Place(BILLING, "billing", "production"),
                new Place(BILLING, "billing", "production-eu"),
                new Place(SHOP, "shop-api", "production-eu"));
    }

    @Test
    void aSummaryRefusesAnEndBeforeItsStartAndCountsThatDoNotAddUp() {
        assertThatIllegalArgumentException().isThrownBy(() -> new MonthlySummary(TENANT, "Acme", OCTOBER, TO, FROM,
                MADE_AT, List.of(), List.of(), new Findings(0, 0, 0, 0, 0, 0, 0), new Response(0, 0, null, 0, 0, 0),
                List.of(), List.of(), List.of())).withMessage("to must not be before from");
        assertThatIllegalArgumentException().isThrownBy(() -> new Findings(0, 0, 0, 0, 0, 1, 2))
                .withMessage("finding counts must not be negative or exceed the open ones");
        assertThatIllegalArgumentException().isThrownBy(() -> new Findings(0, 0, 0, -1, 0, 0, 0))
                .withMessage("finding counts must not be negative or exceed the open ones");
        assertThatIllegalArgumentException().isThrownBy(() -> new Response(0, 0, null, 1, 1, 0))
                .withMessage("a median goes with the count of findings it is taken over");
        assertThatIllegalArgumentException().isThrownBy(() -> new Response(0, 0, Duration.ZERO, 2, 1, 0))
                .withMessage("a median goes with the count of findings it is taken over");
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new PlaceCount(new Place(SHOP, "shop-api", "production"), 0))
                .withMessage("a count is at least one");
    }

    /** A map in this order that may hold null values, which {@code Map.of} refuses. */
    private static Map<String, Object> map(Object... keysAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }

    /** A tenant chain built by hand: each entry hashed and linked as {@code EvidenceLog.append} does it. */
    private static final class Chain {

        private final List<EvidenceEntry> entries = new ArrayList<>();
        private final Map<UUID, UUID> serviceOfDeploy = new HashMap<>();
        private final Map<UUID, String> environmentOfDeploy = new HashMap<>();

        MonthlySummary summarise() {
            return summarise(OCTOBER);
        }

        MonthlySummary summarise(YearMonth month) {
            return MonthlySummaries.summarise(history(), month, MonthlySummaries.end(month), MADE_AT, ENVIRONMENTS,
                    finding -> null, List.of());
        }

        TenantHistory history() {
            return TenantHistoryReader.of(TENANT_REF, entries, actor -> null, (deploy, position) -> null);
        }

        private void add(EvidenceType type, Instant recordedAt, String actor, Map<String, Object> subject,
                         List<ArtefactRef> artefacts) {
            long seq = entries.size() + 1;
            String prev = entries.isEmpty() ? EvidenceEntry.GENESIS_PREV : entries.getLast().hash();
            List<Map<String, Object>> refs = new ArrayList<>();
            for (ArtefactRef ref : artefacts) {
                refs.add(map("name", ref.name(), "sha256", ref.sha256()));
            }
            String canonical = CanonicalJson.canonicalize(map("v", 1, "chain", CHAIN, "tenant", TENANT.toString(),
                    "seq", seq, "type", type.wireName(), "recordedAt", MILLIS.format(recordedAt), "actor", actor,
                    "subject", subject, "artefacts", refs, "prev", prev));
            @SuppressWarnings("unchecked")
            Map<String, Object> readBack =
                    (Map<String, Object>) ((Map<?, ?>) CanonicalJson.parse(canonical)).get("subject");
            entries.add(new EvidenceEntry(CHAIN, TENANT.toString(), seq, type, recordedAt, actor, readBack,
                    artefacts, prev, Sha256.hex(canonical.getBytes(StandardCharsets.UTF_8)), canonical));
        }

        /** A {@code deploy} entry with {@code DeployRecorder}'s subject keys; returns the deploy's id. */
        UUID deploy(Instant recordedAt, UUID service, String environment, String event) {
            UUID deploy = UUID.randomUUID();
            serviceOfDeploy.put(deploy, service);
            environmentOfDeploy.put(deploy, environment);
            add(EvidenceType.DEPLOY, recordedAt, "system", map(
                    "deploy", deploy.toString(),
                    "service", service.toString(),
                    "serviceName", SERVICE_NAMES.get(service),
                    "environment", environment,
                    "event", event,
                    "commit", null,
                    "reportedAt", null,
                    "client", "witnyx 0.5.0",
                    "sbomFormat", "cyclonedx",
                    "sbomSpecVersion", "1.6",
                    "components", 3,
                    "componentsWithPurl", 2,
                    "apiKey", "wx_abcdefgh",
                    "uploadVersion", 1,
                    "gaps", 0), List.of(new ArtefactRef("sbom", "bb".repeat(32)),
                    new ArtefactRef("metadata", "aa".repeat(32))));
            return deploy;
        }

        /** An {@code upload_gap_reported} entry with {@code DeployRecorder}'s subject keys. */
        void gap(Instant recordedAt, UUID service, String environment) {
            add(EvidenceType.UPLOAD_GAP_REPORTED, recordedAt, "system", map(
                    "deploy", UUID.randomUUID().toString(),
                    "service", service.toString(),
                    "serviceName", SERVICE_NAMES.get(service),
                    "environment", environment,
                    "event", "deploy",
                    "commit", null,
                    "failedAt", "2026-09-30T23:00:00.000Z",
                    "reason", "network",
                    "apiKey", "wx_abcdefgh"), List.of());
        }

        UUID opened(Instant recordedAt, UUID deploy, String id) {
            return opened(recordedAt, false, deploy, id);
        }

        /** A {@code finding_opened} entry with {@code Radar}'s subject keys, on the deploy's first component. */
        UUID opened(Instant recordedAt, boolean exploited, UUID deploy, String id) {
            UUID finding = UUID.randomUUID();
            add(EvidenceType.FINDING_OPENED, recordedAt, "system", map(
                    "finding", finding.toString(),
                    "service", serviceOfDeploy.get(deploy).toString(),
                    "environment", environmentOfDeploy.get(deploy),
                    "deploy", deploy.toString(),
                    "component", 0,
                    "vulnerability", List.of(id),
                    "idsCut", false,
                    "exploited", exploited,
                    "basis", List.of()), List.of());
            return finding;
        }

        /** An {@code alert_sent} entry with {@code AlertDispatcher}'s subject keys; {@code listed}: finding, reason. */
        void alert(Instant recordedAt, UUID message, String delivery, Object... listed) {
            List<Map<String, Object>> findings = new ArrayList<>();
            for (int i = 0; i < listed.length; i += 2) {
                findings.add(map("finding", listed[i].toString(), "reason", listed[i + 1]));
            }
            add(EvidenceType.ALERT_SENT, recordedAt, "system", map(
                    "message", message.toString(),
                    "recipient", ANA,
                    "delivery", delivery,
                    "findings", findings), List.of());
        }

        /** An {@code alert_acknowledged} entry as {@code Acknowledgements} writes it: the person is the actor. */
        void ack(Instant recordedAt, UUID finding, UUID message) {
            add(EvidenceType.ALERT_ACKNOWLEDGED, recordedAt, ANA,
                    map("finding", finding.toString(), "message", message.toString()), List.of());
        }

        /** A {@code fixed} or {@code removed} entry as {@code Remediation} writes it. */
        void close(EvidenceType type, Instant recordedAt, UUID finding, UUID deploy) {
            add(type, recordedAt, "system", map("finding", finding.toString(), "deploy", deploy.toString()),
                    List.of());
        }

        /** A {@code not_affected_recorded} entry as {@code Radar} writes it, with the deploy's report. */
        void notAffected(Instant recordedAt, UUID finding, UUID deploy) {
            add(EvidenceType.NOT_AFFECTED_RECORDED, recordedAt, "system", map(
                    "finding", finding.toString(),
                    "deploy", deploy.toString(),
                    "reportFinding", 0), List.of(new ArtefactRef("report", "cc".repeat(32))));
        }
    }
}
