package com.witnyx.cloud.web;

import com.witnyx.cloud.dossier.AlertRecord;
import com.witnyx.cloud.dossier.ClockRecord;
import com.witnyx.cloud.dossier.FindingRecord;
import com.witnyx.cloud.dossier.KnownWhenCitations;
import com.witnyx.cloud.dossier.KnownWhenRecord;
import com.witnyx.cloud.dossier.NotAffectedRecord;
import com.witnyx.cloud.dossier.SightingRecord;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.Identity;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.core.report.TerminalText;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * The tenant's findings (plan C5A, interface 4, rulings 13 and 14 and amendments A11, A12 and A33): the list, and one
 * finding with its evidence entries, known-when and response times. Everything comes from the tenant chain through
 * {@link HistoryCache}, except two things: whether the radar has marked a finding exploited (the {@code findings}
 * projection, {@link ProjectionReads#exploited}) and known-when, which the dossier's own code computes from the
 * ledger ({@link KnownWhenCitations#forFinding}). People's names are looked up for each answer, once per person, so
 * an erased person shows as {@code erased} at once. Another tenant's finding or service answers {@code 404}, as one
 * that does not exist.
 */
@RestController
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class FindingsController {

    private static final String STATE_RULE = "state must be open, closed or all";
    private static final String SYSTEM = "system";
    private static final String PERSON = "person";
    private static final String ERASED = "erased";

    private final HistoryCache histories;
    private final ProjectionReads projections;
    private final KnownWhenCitations knownWhen;
    private final IdentityDirectory identities;
    private final TenantDirectory directory;

    public FindingsController(HistoryCache histories, ProjectionReads projections, KnownWhenCitations knownWhen,
                              IdentityDirectory identities, TenantDirectory directory) {
        this.histories = histories;
        this.projections = projections;
        this.knownWhen = knownWhen;
        this.identities = identities;
        this.directory = directory;
    }

    /**
     * {@code GET /api/v1/findings}: the tenant's findings, newest opened first. {@code state} is {@code open} (not
     * closed, the default), {@code closed} ({@code fixed}, {@code removed} or {@code not_applicable}) or
     * {@code all}; {@code service} keeps one service's, and a service the tenant does not have is {@code 404}.
     */
    @GetMapping(path = "/api/v1/findings", produces = MediaType.APPLICATION_JSON_VALUE)
    public FindingList findings(@AuthenticationPrincipal WebUser user,
                                @RequestParam(name = "service", required = false) @Nullable UUID service,
                                @RequestParam(name = "state", defaultValue = "open") String state) {
        if (!List.of("open", "closed", "all").contains(state)) {
            throw ApiException.badRequest(STATE_RULE);
        }
        if (service != null && directory.service(user.tenant(), service).isEmpty()) {
            throw ApiException.notFound();
        }
        List<FindingRecord> selected = new ArrayList<>();
        for (FindingRecord finding : histories.history(user.tenant()).findings()) {
            boolean closed = finding.closed() != null;
            if ((service == null || service.equals(finding.service()))
                    && (state.equals("all") || closed == state.equals("closed"))) {
                selected.add(finding);
            }
        }
        selected.sort(Comparator.comparingLong((FindingRecord finding) -> finding.opened().seq()).reversed());
        Set<UUID> exploited = projections.exploited(user.tenant());
        List<FindingSummary> findings = new ArrayList<>(selected.size());
        for (FindingRecord finding : selected) {
            findings.add(summary(finding, exploited));
        }
        return new FindingList(findings);
    }

    /** {@code GET /api/v1/findings/{findingId}}: one finding, its evidence entries, known-when and response times. */
    @GetMapping(path = "/api/v1/findings/{findingId}", produces = MediaType.APPLICATION_JSON_VALUE)
    public FindingDetail finding(@AuthenticationPrincipal WebUser user, @PathVariable("findingId") UUID findingId) {
        FindingRecord finding = histories.history(user.tenant()).findings().stream()
                .filter(record -> record.finding().equals(findingId))
                .findFirst()
                .orElseThrow(ApiException::notFound);
        Names names = new Names(user);
        List<FindingEvent> events = new ArrayList<>();
        events.add(new FindingEvent(finding.opened().seq(), finding.opened().recordedAt(),
                EvidenceType.FINDING_OPENED.wireName(), SYSTEM, null,
                finding.exploitedAtOpen() ? "exploited when opened" : null));
        for (NotAffectedRecord decision : finding.notAffected()) {
            events.add(new FindingEvent(decision.entry().seq(), decision.entry().recordedAt(),
                    EvidenceType.NOT_AFFECTED_RECORDED.wireName(), SYSTEM, null,
                    "the report of deploy " + decision.deploy() + " marks it not affected"));
        }
        for (AlertRecord alert : finding.alerts()) {
            events.add(names.event(alert.entry().seq(), alert.entry().recordedAt(), EvidenceType.ALERT_SENT,
                    alert.recipient(), "delivery " + alert.delivery() + ", reason " + alert.reason()));
        }
        if (finding.acknowledged() != null) {
            events.add(names.event(finding.acknowledged().entry().seq(), finding.acknowledged().entry().recordedAt(),
                    EvidenceType.ALERT_ACKNOWLEDGED, finding.acknowledged().actor(), null));
        }
        if (finding.closed() != null) {
            events.add(new FindingEvent(finding.closed().entry().seq(), finding.closed().entry().recordedAt(),
                    finding.closed().as(), SYSTEM, null, "by deploy " + finding.closed().deploy()));
        }
        events.sort(Comparator.comparingLong(FindingEvent::seq));
        ClockRecord clock = finding.clock();
        return new FindingDetail(summary(finding, projections.exploited(user.tenant())), events,
                knownWhen(finding), new ResponseView(clock.firstAcceptedAlert(), clock.acknowledged(),
                clock.closed(), text(clock.timeToAcknowledge()), text(clock.timeToFix())));
    }

    private static FindingSummary summary(FindingRecord finding, Set<UUID> exploited) {
        String state = finding.closed() != null ? finding.closed().as()
                : finding.acknowledged() != null ? "acknowledged" : "open";
        return new FindingSummary(finding.finding(), finding.service(), TerminalText.safe(finding.serviceName()),
                TerminalText.safe(finding.environment()), finding.ids(),
                TerminalText.safe(finding.component().purl()), state, exploited.contains(finding.finding()),
                !finding.notAffected().isEmpty(), finding.opened().recordedAt(),
                finding.closed() == null ? null : finding.closed().at());
    }

    /** Today's ledger answer, one row per sighting: the earliest listing of each source, then the exploited one. */
    private List<KnownWhenView> knownWhen(FindingRecord finding) {
        Optional<KnownWhenRecord> answer = knownWhen.forFinding(finding.component().purl(), finding.ids());
        List<KnownWhenView> rows = new ArrayList<>();
        answer.ifPresent(record -> {
            for (SightingRecord sighting : record.listed()) {
                rows.add(view(sighting, "listed"));
            }
            if (record.exploited() != null) {
                rows.add(view(record.exploited(), "exploited"));
            }
        });
        return rows;
    }

    private static KnownWhenView view(SightingRecord sighting, String kind) {
        return new KnownWhenView(sighting.source(), kind, sighting.asOf(), sighting.dayPrecision(), sighting.grade());
    }

    private static @Nullable String text(@Nullable Duration duration) {
        return duration == null ? null : duration.toString();
    }

    /** People's names for one answer: each actor is looked up once, and an erased person has none. */
    private final class Names {

        private final WebUser user;
        private final Map<String, Optional<String>> byActor = new HashMap<>();

        Names(WebUser user) {
            this.user = user;
        }

        /** An entry that names a person: by their name while they exist, as erased once they do not. */
        FindingEvent event(long seq, Instant recordedAt, EvidenceType type, String actor,
                           @Nullable String detail) {
            if (SYSTEM.equals(actor)) {
                return new FindingEvent(seq, recordedAt, type.wireName(), SYSTEM, null, detail);
            }
            Optional<String> name = byActor.computeIfAbsent(actor,
                    key -> identities.resolve(user.tenant(), key).map(Identity::displayName));
            return new FindingEvent(seq, recordedAt, type.wireName(), name.isPresent() ? PERSON : ERASED,
                    name.map(TerminalText::safe).orElse(null), detail);
        }
    }
}
