package com.witnyx.cloud.summary;

import com.witnyx.cloud.alert.Delivery;
import com.witnyx.cloud.dossier.AlertRecord;
import com.witnyx.cloud.dossier.ClockRecord;
import com.witnyx.cloud.dossier.CloseRecord;
import com.witnyx.cloud.dossier.DeployRecord;
import com.witnyx.cloud.dossier.FindingRecord;
import com.witnyx.cloud.dossier.KnownWhenCitations;
import com.witnyx.cloud.dossier.KnownWhenRecord;
import com.witnyx.cloud.dossier.NotAffectedRecord;
import com.witnyx.cloud.dossier.SightingRecord;
import com.witnyx.cloud.dossier.SourceCoverage;
import com.witnyx.cloud.dossier.TenantHistory;
import com.witnyx.cloud.dossier.TenantHistoryReader;
import com.witnyx.cloud.dossier.UploadGapRecord;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.summary.MonthlySummary.Findings;
import com.witnyx.cloud.summary.MonthlySummary.Place;
import com.witnyx.cloud.summary.MonthlySummary.PlaceCount;
import com.witnyx.cloud.summary.MonthlySummary.Response;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

/**
 * Builds a tenant's {@link MonthlySummary} from evidence (plan C5B2, rulings 5 and 6, amendments A1, A6, A7, A10
 * and A11), as the dossier does: the tenant's chain through {@link TenantHistoryReader#readWithoutNames}, since the
 * summary names no person, and never the {@code deploys}, {@code findings} or {@code alert_deliveries} projections.
 * A finding still open at the period's end is known exploited when its own {@code finding_opened} entry says it was
 * exploited when opened, or else when the ledger's exploited sighting, read as a dossier reads it through
 * {@link KnownWhenCitations#forFinding} by the finding's package URL and identifiers, is before {@code to}: the
 * entry is the record itself, so the count never shows fewer than the evidence says (the controller's ruling on
 * amendment A1). The ledger is asked about such findings that were not exploited when opened, once per package URL
 * and identifiers in one {@link #build} (review ruling R12). The sources' coverage comes from the caller, which reads
 * it once per run for every tenant: it is global and holds no customer text.
 * <p>
 * An entry is in the period when its {@code recordedAt} is at or after {@code from} and before {@code to}. A finding
 * is closed at its closing deploy's own entry time ({@code CloseRecord.at}), as in a dossier, so a {@code fixed} entry
 * written just after {@code to} for a deploy recorded before it closes the finding in the period: the numbers are as
 * the chain stands when the summary is made. A finding is marked not affected in the month of its first
 * {@code not_affected_recorded} entry only: the radar records a standing decision again for each new latest
 * production deploy whose report keeps it, so a later entry is not a new decision (review ruling R2). The median time
 * to fix leaves out a finding with a {@code not_affected_recorded} entry before its {@code fixed} or {@code removed}
 * entry in the chain: the customer had decided it did not affect them, so its later close is not a fix; it still
 * counts as closed (review ruling R10). It also leaves out a {@code not_applicable} close, which has no time to fix
 * (issue #16). Services are known from their {@code deploy} entries, never from the
 * {@code services} table, and a service is named as its first {@code deploy} entry names it. Nothing is logged: the
 * caller says what it did.
 */
@Service
public class MonthlySummaries {

    private static final String DEPLOY = "deploy";
    private static final String FIXED = EvidenceType.FIXED.wireName();
    private static final String REMOVED = EvidenceType.REMOVED.wireName();
    private static final String ACCEPTED = Delivery.ACCEPTED.wireName();
    private static final Comparator<Place> PLACE_ORDER = Comparator.comparing(Place::serviceName)
            .thenComparing(Place::environment).thenComparing(Place::service);

    private final TenantHistoryReader histories;
    private final KnownWhenCitations knownWhen;
    private final List<String> environments;
    private final Clock clock;

    public MonthlySummaries(TenantHistoryReader histories, KnownWhenCitations knownWhen, LedgerProperties ledger,
                            Clock clock) {
        this.histories = histories;
        this.knownWhen = knownWhen;
        this.environments = List.copyOf(new LinkedHashSet<>(ledger.productionEnvironments()));
        this.clock = clock;
    }

    /** The first instant of {@code month}: its first day at 00:00 UTC (amendment A10). */
    public static Instant start(YearMonth month) {
        return month.atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant();
    }

    /** The first instant after {@code month}: the next month's first day at 00:00 UTC. */
    public static Instant end(YearMonth month) {
        return start(month.plusMonths(1));
    }

    /**
     * The tenant's summary of {@code month}, up to {@code to}, as its chain stands now.
     *
     * @param to       the period's end, excluded: {@link #end} for a past month, or now for the current month
     * @param coverage the sources' coverage of [{@link #start}, {@code to}), as the caller read it
     * @throws IllegalArgumentException for an unknown tenant, or a {@code to} outside the month or after now
     * @throws IllegalStateException    when the chain or the ledger does not read as written (the readers' refusals)
     */
    public MonthlySummary build(UUID tenant, YearMonth month, Instant to, List<SourceCoverage> coverage) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(month, "month");
        Objects.requireNonNull(to, "to");
        Objects.requireNonNull(coverage, "coverage");
        if (to.isBefore(start(month)) || to.isAfter(end(month))) {
            throw new IllegalArgumentException("to must be within the month");
        }
        if (to.isAfter(clock.instant())) {
            throw new IllegalArgumentException("to must not be after now");
        }
        TenantHistory history = histories.readWithoutNames(tenant);
        // findings on one package with the same identifiers get one answer: the ledger is asked once for them
        Map<LedgerQuestion, Optional<Instant>> answers = new HashMap<>();
        Function<FindingRecord, @Nullable Instant> exploitedSince = finding -> answers.computeIfAbsent(
                new LedgerQuestion(finding.component().purl(), finding.ids()), this::exploitedSince).orElse(null);
        return summarise(history, month, to, clock.instant(), environments, exploitedSince, coverage);
    }

    /** The time of the exploited sighting in the ledger's answer, as a dossier cites it, or empty without one. */
    private Optional<Instant> exploitedSince(LedgerQuestion question) {
        return knownWhen.forFinding(question.purl(), question.ids())
                .map(KnownWhenRecord::exploited)
                .map(SightingRecord::asOf);
    }

    /**
     * The summary that {@code history} gives: what {@link #build} returns once it has read the chain. Tests give
     * their own history.
     *
     * @param madeAt         when the summary is made
     * @param environments   the production environments, in configuration order, each once
     * @param exploitedSince the time of a finding's exploited sighting in the ledger, or null when it has none; asked
     *                       only for the findings open at {@code to} that were not exploited when opened
     */
    static MonthlySummary summarise(TenantHistory history, YearMonth month, Instant to, Instant madeAt,
                                    List<String> environments,
                                    Function<FindingRecord, @Nullable Instant> exploitedSince,
                                    List<SourceCoverage> coverage) {
        Instant from = start(month);
        Map<UUID, String> names = new HashMap<>();
        Set<UUID> deploying = new HashSet<>();
        Map<Key, Integer> deploys = new HashMap<>();
        Map<Key, Integer> releases = new HashMap<>();
        for (DeployRecord deploy : history.deploys()) {
            names.putIfAbsent(deploy.service(), deploy.serviceName());
            Instant at = deploy.entry().recordedAt();
            boolean isDeploy = DEPLOY.equals(deploy.event());
            if (isDeploy && at.isBefore(to)) {
                deploying.add(deploy.service());
            }
            if (within(at, from, to)) {
                (isDeploy ? deploys : releases).merge(new Key(deploy.service(), deploy.environment()), 1,
                        Integer::sum);
            }
        }

        Map<Key, Integer> failures = new HashMap<>();
        for (UploadGapRecord gap : history.uploadGaps()) {
            if (within(gap.entry().recordedAt(), from, to)) {
                failures.merge(new Key(gap.service(), gap.environment()), 1, Integer::sum);
            }
        }

        List<Place> withoutDeploy = new ArrayList<>();
        for (UUID service : deploying) {
            for (String environment : environments) {
                if (!deploys.containsKey(new Key(service, environment))) {
                    withoutDeploy.add(place(new Key(service, environment), names));
                }
            }
        }
        withoutDeploy.sort(PLACE_ORDER);

        int opened = 0;
        int fixed = 0;
        int removed = 0;
        int notApplicable = 0;
        int notAffected = 0;
        int open = 0;
        int openKnownExploited = 0;
        int acknowledgements = 0;
        Set<Long> acceptedAlerts = new HashSet<>();
        List<Duration> timesToFix = new ArrayList<>();
        int fromAlert = 0;
        for (FindingRecord finding : history.findings()) {
            Instant openedAt = finding.opened().recordedAt();
            if (within(openedAt, from, to)) {
                opened++;
            }
            CloseRecord closed = finding.closed();
            if (closed != null && within(closed.at(), from, to)) {
                if (FIXED.equals(closed.as())) {
                    fixed++;
                } else if (REMOVED.equals(closed.as())) {
                    removed++;
                } else {
                    notApplicable++;
                }
                ClockRecord clock = finding.clock();
                if (clock.timeToFix() != null && !markedBeforeClose(finding.notAffected(), closed)) {
                    timesToFix.add(clock.timeToFix());
                    if (ClockRecord.FROM_ALERT.equals(clock.fixMeasuredFrom())) {
                        fromAlert++;
                    }
                }
            }
            // the entries are in chain order: the first is the decision, later ones record it again for later deploys
            Instant firstMarked = finding.notAffected().isEmpty()
                    ? null : finding.notAffected().getFirst().entry().recordedAt();
            boolean markedBefore = firstMarked != null && firstMarked.isBefore(to);
            if (firstMarked != null && within(firstMarked, from, to)) {
                notAffected++;
            }
            boolean closedBefore = closed != null && closed.at().isBefore(to);
            if (openedAt.isBefore(to) && !closedBefore && !markedBefore) {
                open++;
                if (finding.exploitedAtOpen() || seenBefore(exploitedSince.apply(finding), to)) {
                    openKnownExploited++;
                }
            }
            for (AlertRecord alert : finding.alerts()) {
                if (ACCEPTED.equals(alert.delivery()) && within(alert.entry().recordedAt(), from, to)) {
                    // one alert_sent entry is one email to one person, however many findings it lists
                    acceptedAlerts.add(alert.entry().seq());
                }
            }
            if (finding.acknowledged() != null && within(finding.acknowledged().entry().recordedAt(), from, to)) {
                acknowledgements++;
            }
        }

        Response response = new Response(acceptedAlerts.size(), acknowledgements, median(timesToFix),
                timesToFix.size(), fromAlert, timesToFix.size() - fromAlert);
        return new MonthlySummary(history.tenant().id(), history.tenant().name(), month, from, to, madeAt,
                counts(deploys, names), counts(releases, names),
                new Findings(opened, fixed, removed, notApplicable, notAffected, open, openKnownExploited), response,
                counts(failures, names), withoutDeploy, coverage);
    }

    /**
     * The median (ruling 6): the middle value, or with an even count the mean of the two middle values; null when
     * there is none. {@link SummaryText#duration} shows it in whole minutes, rounded down.
     */
    static @Nullable Duration median(List<Duration> durations) {
        if (durations.isEmpty()) {
            return null;
        }
        List<Duration> sorted = durations.stream().sorted().toList();
        int middle = sorted.size() / 2;
        return sorted.size() % 2 == 1
                ? sorted.get(middle)
                : sorted.get(middle - 1).plus(sorted.get(middle)).dividedBy(2);
    }

    /** Each place with its count, ordered by service name, then environment, then service id. */
    private static List<PlaceCount> counts(Map<Key, Integer> counts, Map<UUID, String> names) {
        List<PlaceCount> list = new ArrayList<>(counts.size());
        counts.forEach((key, count) -> list.add(new PlaceCount(place(key, names), count)));
        list.sort(Comparator.comparing(PlaceCount::place, PLACE_ORDER));
        return list;
    }

    /**
     * The place of {@code key}, named as the service's first {@code deploy} entry names it. {@code DeployRecorder}
     * writes the reporting upload's {@code deploy} entry right after its {@code upload_gap_reported} entries, so
     * every service in a chain has one; a chain built otherwise shows the service's id.
     */
    private static Place place(Key key, Map<UUID, String> names) {
        return new Place(key.service(), names.getOrDefault(key.service(), key.service().toString()),
                key.environment());
    }

    /** True when a not-affected entry comes before the close's entry in the chain. */
    private static boolean markedBeforeClose(List<NotAffectedRecord> decisions, CloseRecord closed) {
        return !decisions.isEmpty() && decisions.getFirst().entry().seq() < closed.entry().seq();
    }

    private static boolean seenBefore(@Nullable Instant at, Instant to) {
        return at != null && at.isBefore(to);
    }

    private static boolean within(Instant at, Instant from, Instant to) {
        return !at.isBefore(from) && at.isBefore(to);
    }

    /** One service in one environment, before it is named. */
    private record Key(UUID service, String environment) {
    }

    /** What the ledger is asked about a finding: its package URL, or null without one, and its identifiers. */
    private record LedgerQuestion(@Nullable String purl, List<String> ids) {
    }
}
