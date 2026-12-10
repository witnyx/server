package com.witnyx.cloud.dossier;

import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;

/**
 * Assembles one tenant's dossier for one scope (rulings 1, 5 to 8 and 10) from the readers: the tenant's history
 * from its chain ({@link TenantHistoryReader}), today's ledger answer for each finding ({@link KnownWhenCitations}),
 * the sources' coverage ({@link SourceCoverageReader}) and the anchors of every cited entry
 * ({@link AnchorCitations}). It only reads; the {@code export} entry is the exporter's.
 * <p>
 * What a scope holds; "recorded" means an entry's {@code recordedAt}:
 * <ul>
 *   <li>A service and a period [{@code from}, {@code to}): the service's {@code deploy} and {@code release} events
 *       recorded in the period, in every environment; for each production environment, the service's last
 *       {@code deploy} event there, in chain order, recorded before {@code from} (in production at the start); its
 *       upload gaps recorded in the period; and its findings opened before {@code to} and not closed before
 *       {@code from}, where a finding is closed at its closing deploy's time. For each production environment, in
 *       the configuration's order, the stretches of 24 hours or more between {@code from}, the service's
 *       {@code deploy} events there recorded in the period, and {@code to} are quiet periods (ruling 10).</li>
 *   <li>A vulnerability: every finding of the tenant, in any service, that has the identifier, compared ignoring
 *       case, among the identifiers stored when it opened or those of today's ledger answer for it. So every
 *       finding of the tenant is answered before the selection. No upload gaps, no quiet periods, nothing in
 *       production at a start.</li>
 * </ul>
 * In both, the deploys that a finding cites (its opening, not-affected and closing deploys) are listed too; every
 * deploy is listed once, in chain order. Each finding carries today's ledger answer (ruling 7).
 * <p>
 * The cited entries are, in the tenant chain, the head the dossier describes (so its anchors cover every entry before
 * it, other services' entries and earlier {@code export} entries included), each listed deploy, each upload gap and
 * each event of each finding (opened, not affected, alert, acknowledgement, close); in the system chain, each
 * sighting of each finding's known-when answer, listed or exploited, and each ledger record of each finding's basis.
 * Each one is named with its first anchor and its first qualified anchor (ruling 5), among the anchors up to the
 * highest anchor id read once after the history ({@link AnchorCitations#cut}), so that an anchor committing while
 * the entries are read is counted for none of them. Each cited system entry brings
 * the system entries after it up to the higher of the system leaves of those two anchors, so the run links to both
 * anchored heads (ruling 6). Each named anchor is included once with its leaves of the tenant chain and the system
 * chain. The one log line holds counts and the tenant's id only.
 * <p>
 * Everything from the history on is read in one scope of the tenant, which the history reader's own scope joins: the
 * anchors' leaves of the tenant chain are visible only there once the evidence tables have row-level security (plan
 * M9b, ruling M9b-1).
 */
@Service
public class DossierAssembler {

    /** The shortest stretch without a recorded deploy that is a quiet period (ruling 10). */
    static final Duration QUIET = Duration.ofHours(24);

    private static final Logger LOG = LoggerFactory.getLogger(DossierAssembler.class);
    private static final String DEPLOY = "deploy";

    private final TenantHistoryReader histories;
    private final KnownWhenCitations knownWhen;
    private final SourceCoverageReader coverage;
    private final AnchorCitations anchors;
    private final TenantDirectory directory;
    private final EvidenceLog evidence;
    private final List<String> environments;
    private final Clock clock;
    private final TenantScope tenantScope;

    public DossierAssembler(TenantHistoryReader histories, KnownWhenCitations knownWhen,
                            SourceCoverageReader coverage, AnchorCitations anchors, TenantDirectory directory,
                            EvidenceLog evidence, LedgerProperties ledger, Clock clock, TenantScope scope) {
        this.histories = histories;
        this.knownWhen = knownWhen;
        this.coverage = coverage;
        this.anchors = anchors;
        this.directory = directory;
        this.evidence = evidence;
        this.environments = List.copyOf(new LinkedHashSet<>(ledger.productionEnvironments()));
        this.clock = clock;
        this.tenantScope = scope;
    }

    /**
     * The tenant's dossier for {@code scope}, describing its chain up to the head the history read first.
     * {@code generatedAt} is the clock's instant once the history is read, cut to milliseconds, so every entry the
     * dossier describes was recorded at or before it.
     *
     * @throws IllegalArgumentException for an unknown tenant, a service the tenant does not have, or a period that
     *                                  ends after now
     * @throws IllegalStateException    when the evidence or the ledger does not read as written (the readers'
     *                                  refusals), or a finding cites a deploy the tenant chain does not hold
     */
    public Dossier assemble(UUID tenant, DossierScope scope) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(scope, "scope");
        boolean byService = scope.kind() == DossierScope.Kind.SERVICE;
        if (byService && scope.to().isAfter(clock.instant())) {
            throw new IllegalArgumentException("to must not be after now");
        }
        return tenantScope.call(tenant, () -> fromHistory(tenant, scope, histories.read(tenant)));
    }

    /** The rest of {@link #assemble}, once the history is read, inside the tenant's scope. */
    private Dossier fromHistory(UUID tenant, DossierScope scope, TenantHistory history) {
        boolean byService = scope.kind() == DossierScope.Kind.SERVICE;
        // One cut for every anchoring read: an anchor that commits between two reads is seen by neither.
        long cut = anchors.cut();
        String serviceName = null;
        if (byService) {
            serviceName = directory.service(tenant, scope.service()).map(ServiceInfo::name)
                    .orElseThrow(() -> new IllegalArgumentException("unknown service"));
        }
        Instant generatedAt = clock.instant().truncatedTo(ChronoUnit.MILLIS);

        Selection selection = new Selection(this::answered);
        if (byService) {
            selection.service(history, scope.service(), scope.from(), scope.to(), environments);
        } else {
            selection.vulnerability(history, scope.vulnerability());
        }
        Map<UUID, DeployRecord> deploysById = new HashMap<>();
        for (DeployRecord deploy : history.deploys()) {
            deploysById.putIfAbsent(deploy.deploy(), deploy);
        }
        List<FindingRecord> findings = selection.findings;
        for (FindingRecord finding : findings) {
            selection.cite(deploysById, finding.component().deploy());
            for (NotAffectedRecord decision : finding.notAffected()) {
                selection.cite(deploysById, decision.deploy());
            }
            if (finding.closed() != null) {
                selection.cite(deploysById, finding.closed().deploy());
            }
        }
        Instant coverageFrom = byService ? scope.from() : findings.stream()
                .map(finding -> finding.opened().recordedAt()).min(Comparator.naturalOrder()).orElse(generatedAt);
        Instant coverageTo = byService ? scope.to() : generatedAt;
        List<SourceCoverage> sources = coverage.coverage(coverageFrom, coverageTo);

        long tenantChain = history.tenant().chain();
        long systemChain = evidence.systemChainId();
        List<DeployRecord> deploys = List.copyOf(selection.deploys.values());
        List<EntryAnchoring> anchoring = new ArrayList<>();
        for (Cited cited : cited(history.chain(), systemChain, deploys, selection.uploadGaps, findings)) {
            anchoring.add(anchors.anchoring(cited.chain(), cited.seq(), cut));
        }
        SortedSet<Long> anchorIds = new TreeSet<>();
        for (EntryAnchoring entry : anchoring) {
            if (entry.anchor() != null) {
                anchorIds.add(entry.anchor());
            }
            if (entry.qualifiedAnchor() != null) {
                anchorIds.add(entry.qualifiedAnchor());
            }
        }
        List<AnchorRecord> anchorRecords = new ArrayList<>();
        Map<Long, Long> systemLeaves = new HashMap<>();
        for (long id : anchorIds) {
            AnchorRecord record = anchors.record(id, List.of(tenantChain, systemChain));
            anchorRecords.add(record);
            for (LeafRecord leaf : record.leaves()) {
                if (leaf.chain() == systemChain) {
                    systemLeaves.put(id, leaf.seq());
                }
            }
        }
        SortedSet<Long> systemSeqs = new TreeSet<>();
        for (EntryAnchoring entry : anchoring) {
            if (entry.chain() == systemChain) {
                long last = entry.seq();
                if (entry.anchor() != null) {
                    last = Math.max(last, systemLeaves.get(entry.anchor()));
                }
                if (entry.qualifiedAnchor() != null) {
                    last = Math.max(last, systemLeaves.get(entry.qualifiedAnchor()));
                }
                for (long seq = entry.seq(); seq <= last; seq++) {
                    systemSeqs.add(seq);
                }
            }
        }

        LOG.info("dossier: tenant {}: {} deploys, {} findings, {} anchors, {} system entries", tenant,
                deploys.size(), findings.size(), anchorRecords.size(), systemSeqs.size());
        return new Dossier(generatedAt, history.tenant(), scope, serviceName, history.chain(), deploys,
                selection.currentAtStart, selection.quietPeriods, selection.uploadGaps, findings, sources, anchoring,
                anchorRecords, List.copyOf(systemSeqs));
    }

    /** The finding with today's ledger answer (ruling 7), or with none when no vulnerability shares an identifier. */
    private FindingRecord answered(FindingRecord finding) {
        return finding.withKnownWhen(knownWhen.forFinding(finding.component().purl(), finding.ids()).orElse(null));
    }

    /** Every cited entry once, in chain then seq order (the class comment says which). */
    private static SortedSet<Cited> cited(ChainRef head, long systemChain, List<DeployRecord> deploys,
                                          List<UploadGapRecord> uploadGaps, List<FindingRecord> findings) {
        SortedSet<Cited> cited = new TreeSet<>(Comparator.comparingLong(Cited::chain).thenComparingLong(Cited::seq));
        long tenantChain = head.chain();
        if (head.headSeq() > 0) {
            cited.add(new Cited(tenantChain, head.headSeq()));
        }
        for (DeployRecord deploy : deploys) {
            cited.add(new Cited(tenantChain, deploy.entry().seq()));
        }
        for (UploadGapRecord gap : uploadGaps) {
            cited.add(new Cited(tenantChain, gap.entry().seq()));
        }
        for (FindingRecord finding : findings) {
            cited.add(new Cited(tenantChain, finding.opened().seq()));
            for (NotAffectedRecord decision : finding.notAffected()) {
                cited.add(new Cited(tenantChain, decision.entry().seq()));
            }
            for (AlertRecord alert : finding.alerts()) {
                cited.add(new Cited(tenantChain, alert.entry().seq()));
            }
            if (finding.acknowledged() != null) {
                cited.add(new Cited(tenantChain, finding.acknowledged().entry().seq()));
            }
            if (finding.closed() != null) {
                cited.add(new Cited(tenantChain, finding.closed().entry().seq()));
            }
            for (BasisRef basis : finding.basis()) {
                cited.add(new Cited(systemChain, basis.systemSeq()));
            }
            KnownWhenRecord answer = finding.knownWhen();
            if (answer != null) {
                for (SightingRecord sighting : answer.listed()) {
                    cited.add(new Cited(systemChain, sighting.systemSeq()));
                }
                if (answer.exploited() != null) {
                    cited.add(new Cited(systemChain, answer.exploited().systemSeq()));
                }
            }
        }
        return cited;
    }

    /** An entry the dossier cites. */
    private record Cited(long chain, long seq) {
    }

    /**
     * What the scope selects from the history (ruling 1), and the quiet periods of a service scope (ruling 10). Each
     * selected finding carries today's ledger answer.
     */
    private static final class Selection {

        final SortedMap<Long, DeployRecord> deploys = new TreeMap<>();
        final List<UUID> currentAtStart = new ArrayList<>();
        final List<QuietPeriod> quietPeriods = new ArrayList<>();
        final List<UploadGapRecord> uploadGaps = new ArrayList<>();
        final List<FindingRecord> findings = new ArrayList<>();
        private final Function<FindingRecord, FindingRecord> answer;

        /** {@code answer} gives a finding with today's ledger answer. */
        Selection(Function<FindingRecord, FindingRecord> answer) {
            this.answer = answer;
        }

        void service(TenantHistory history, UUID service, Instant from, Instant to, List<String> environments) {
            for (String environment : environments) {
                DeployRecord current = null;
                List<Instant> points = new ArrayList<>(List.of(from, to));
                for (DeployRecord deploy : history.deploys()) {
                    if (deploy.service().equals(service) && deploy.environment().equals(environment)
                            && deploy.event().equals(DEPLOY)) {
                        Instant at = deploy.entry().recordedAt();
                        if (at.isBefore(from)) {
                            current = deploy;
                        } else if (at.isBefore(to)) {
                            points.add(at);
                        }
                    }
                }
                if (current != null) {
                    currentAtStart.add(current.deploy());
                    deploys.put(current.entry().seq(), current);
                }
                points.sort(Comparator.naturalOrder());
                for (int i = 1; i < points.size(); i++) {
                    if (Duration.between(points.get(i - 1), points.get(i)).compareTo(QUIET) >= 0) {
                        quietPeriods.add(new QuietPeriod(environment, points.get(i - 1), points.get(i)));
                    }
                }
            }
            for (DeployRecord deploy : history.deploys()) {
                if (deploy.service().equals(service) && within(deploy.entry(), from, to)) {
                    deploys.put(deploy.entry().seq(), deploy);
                }
            }
            for (UploadGapRecord gap : history.uploadGaps()) {
                if (gap.service().equals(service) && within(gap.entry(), from, to)) {
                    uploadGaps.add(gap);
                }
            }
            for (FindingRecord finding : history.findings()) {
                if (finding.service().equals(service) && finding.opened().recordedAt().isBefore(to)
                        && (finding.closed() == null || !finding.closed().at().isBefore(from))) {
                    findings.add(answer.apply(finding));
                }
            }
        }

        void vulnerability(TenantHistory history, String identifier) {
            String wanted = identifier.toLowerCase(Locale.ROOT);
            for (FindingRecord finding : history.findings()) {
                FindingRecord answered = answer.apply(finding);
                if (names(answered.ids(), wanted)
                        || (answered.knownWhen() != null && names(answered.knownWhen().ids(), wanted))) {
                    findings.add(answered);
                }
            }
        }

        /** Lists the deploy a finding cites. */
        void cite(Map<UUID, DeployRecord> byId, UUID deploy) {
            DeployRecord record = byId.get(deploy);
            if (record == null) {
                throw new IllegalStateException("cited deploy not in the chain");
            }
            deploys.put(record.entry().seq(), record);
        }

        private static boolean within(EntryRef entry, Instant from, Instant to) {
            return !entry.recordedAt().isBefore(from) && entry.recordedAt().isBefore(to);
        }

        /** Whether {@code ids} hold {@code wanted}, a lower-cased identifier, ignoring case. */
        private static boolean names(List<String> ids, String wanted) {
            for (String id : ids) {
                if (id.toLowerCase(Locale.ROOT).equals(wanted)) {
                    return true;
                }
            }
            return false;
        }
    }
}
