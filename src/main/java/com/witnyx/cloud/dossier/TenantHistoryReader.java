package com.witnyx.cloud.dossier;

import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.radar.ComponentKey;
import com.witnyx.cloud.radar.ProductionDeploys;
import com.witnyx.cloud.tenant.Identity;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.web.LimitProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BiFunction;
import java.util.function.Function;

/**
 * Reads one tenant's history from its evidence chain (rulings 2 and 11), never from the {@code deploys},
 * {@code findings} or {@code alert_deliveries} projections. It reads the chain's head first, then every entry from
 * seq 1 to that head in pages; an entry appended meanwhile is not part of the history. Three things come from
 * outside the chain: the tenant's name, a component's package URL ({@code deploy_components}, a copy of the stored
 * SBOM's, by deploy and position) and a person's display name ({@code identities}, while the person exists; an
 * erased person keeps their actor {@code user:<uuid>} and has no name). Email addresses are never read.
 * <p>
 * The entries are read as their writers write them: {@code DeployRecorder} ({@code deploy},
 * {@code upload_gap_reported}), {@code Radar} ({@code finding_opened}, {@code not_affected_recorded}),
 * {@code AlertDispatcher} ({@code alert_sent}), {@code Acknowledgements} ({@code alert_acknowledged}) and
 * {@code Remediation} ({@code fixed}, {@code removed}, {@code not_applicable}). Other entry types, {@code export}
 * among them, are not part of the history and are skipped, as is an event about a finding the chain never opened.
 * Nothing is logged.
 */
@Service
public class TenantHistoryReader {

    /** The most entries read at once: {@link EvidenceLog#entries}'s limit. */
    static final int PAGE_SIZE = 1000;

    /** The default of {@code witnyx.limits.max-history-entries}, for tests that do not set it. */
    static final int DEFAULT_MAX_ENTRIES = 100_000;

    private final EvidenceLog evidence;
    private final TenantDirectory directory;
    private final IdentityDirectory identities;
    private final ProductionDeploys deploys;
    private final TenantScope scope;
    private final int pageSize;
    private final long maxEntries;

    @Autowired
    public TenantHistoryReader(EvidenceLog evidence, TenantDirectory directory, IdentityDirectory identities,
                               ProductionDeploys deploys, TenantScope scope, LimitProperties limits) {
        this(evidence, directory, identities, deploys, scope, PAGE_SIZE, limits.maxHistoryEntries());
    }

    /** As the injected constructor, with the default limit of {@value #DEFAULT_MAX_ENTRIES} entries. */
    public TenantHistoryReader(EvidenceLog evidence, TenantDirectory directory, IdentityDirectory identities,
                               ProductionDeploys deploys, TenantScope scope) {
        this(evidence, directory, identities, deploys, scope, PAGE_SIZE, DEFAULT_MAX_ENTRIES);
    }

    /** As the public constructor, with a smaller page; tests use it to cross a page boundary. */
    TenantHistoryReader(EvidenceLog evidence, TenantDirectory directory, IdentityDirectory identities,
                        ProductionDeploys deploys, TenantScope scope, int pageSize) {
        this(evidence, directory, identities, deploys, scope, pageSize, DEFAULT_MAX_ENTRIES);
    }

    /** As above, with the most entries one read takes; tests use a small number. */
    TenantHistoryReader(EvidenceLog evidence, TenantDirectory directory, IdentityDirectory identities,
                        ProductionDeploys deploys, TenantScope scope, int pageSize, long maxEntries) {
        this.evidence = evidence;
        this.directory = directory;
        this.identities = identities;
        this.deploys = deploys;
        this.scope = scope;
        this.pageSize = pageSize;
        this.maxEntries = maxEntries;
    }

    /**
     * The tenant's history, up to the head of its chain when the read began. Everything runs in one scope of the
     * tenant, which joins a transaction already scoped to it. Only the package URLs the findings name are read, in one
     * query for each 1,000 of them, and each person's name once.
     *
     * @throws IllegalArgumentException for an unknown tenant
     * @throws HistoryTooLargeException when the chain has more entries than {@code witnyx.limits.max-history-entries};
     *                                  the head's seq says so, and nothing else is read (plan M9d, scan F1)
     * @throws IllegalStateException    when the chain does not read as the writers wrote it; the message names the
     *                                  entry by chain and seq only
     */
    public TenantHistory read(UUID tenant) {
        return read(tenant, true);
    }

    /**
     * As {@link #read}, without people's names: every alert's {@code recipientName} and every acknowledgement's
     * {@code name} is null, and the actors stay. The web app keeps this history in memory (plan C5A, amendment A11).
     * Erasing a person writes no evidence, so a name kept beside the chain would outlive the person; the web app
     * looks names up for each answer instead.
     *
     * @throws IllegalArgumentException for an unknown tenant
     * @throws HistoryTooLargeException as {@link #read}
     * @throws IllegalStateException    as {@link #read}
     */
    public TenantHistory readWithoutNames(UUID tenant) {
        return read(tenant, false);
    }

    private TenantHistory read(UUID tenant, boolean withNames) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> {
            TenantInfo info = directory.tenant(tenant)
                    .orElseThrow(() -> new IllegalArgumentException("unknown tenant"));
            long chain = info.evidenceChainId();
            long head = evidence.head(chain).map(EvidenceEntry::seq).orElse(0L);
            if (head > maxEntries) {
                throw new HistoryTooLargeException(tenant, head, maxEntries);
            }
            List<EvidenceEntry> entries = new ArrayList<>();
            while (entries.size() < head) {
                int limit = (int) Math.min(pageSize, head - entries.size());
                List<EvidenceEntry> page = evidence.entries(chain, entries.size() + 1L, limit);
                if (page.size() != limit) {
                    throw new IllegalStateException("the tenant chain is shorter than its head; verify the chain");
                }
                entries.addAll(page);
            }
            Map<String, Optional<String>> names = new HashMap<>();
            Map<ComponentKey, String> purls = deploys.purls(tenant, openedComponents(entries));
            return of(new TenantRef(tenant, info.name(), chain), entries,
                    actor -> withNames ? names.computeIfAbsent(actor,
                            key -> identities.resolve(tenant, key).map(Identity::displayName)).orElse(null) : null,
                    (deploy, position) -> purls.get(new ComponentKey(deploy, position)));
        });
    }

    /**
     * The history that {@code entries} record: what {@link #read} builds once it has read them. Tests give their
     * own entries.
     *
     * @param tenant  the tenant; {@code tenant.chain()} is the chain the entries must belong to
     * @param entries the tenant chain from seq 1, in seq order; its last entry is the head
     * @param names   a person's display name by actor, or null when there is none
     * @param purls   a component's package URL by deploy and position, or null when there is none
     * @throws IllegalArgumentException when the entries are not the tenant's chain from seq 1, in order
     * @throws IllegalStateException    when an entry does not read as its type, or when a finding's opening deploy
     *                                  or a close's deploy has no {@code deploy} entry before it
     */
    public static TenantHistory of(TenantRef tenant, List<EvidenceEntry> entries, Function<String, String> names,
                                   BiFunction<UUID, Integer, String> purls) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(entries, "entries");
        Objects.requireNonNull(names, "names");
        Objects.requireNonNull(purls, "purls");
        History history = new History(names, purls);
        long seq = 0;
        for (EvidenceEntry entry : entries) {
            seq++;
            if (entry.chainId() != tenant.chain() || entry.seq() != seq) {
                throw new IllegalArgumentException("entries must be the tenant chain from seq 1, in seq order");
            }
            try {
                history.add(entry);
            } catch (ClassCastException | NullPointerException | IllegalArgumentException | DateTimeException
                     | ArithmeticException e) {
                throw new IllegalStateException("evidence entry " + entry.chainId() + "/" + entry.seq()
                        + " does not read as a " + entry.type().wireName() + " entry", e);
            }
        }
        EvidenceEntry last = entries.isEmpty() ? null : entries.getLast();
        ChainRef chain = last == null
                ? new ChainRef(tenant.chain(), 0, null) : new ChainRef(tenant.chain(), last.seq(), last.hash());
        return new TenantHistory(tenant, chain, history.deploys, history.uploadGaps, history.findings());
    }

    /**
     * The (deploy, position) of every component a {@code finding_opened} entry names, and nothing else: the reader
     * loads those package URLs only, never a deploy's whole list (plan M9d, scan F1). An entry that does not read
     * as one is skipped here; {@link #of} refuses it.
     */
    private static Set<ComponentKey> openedComponents(List<EvidenceEntry> entries) {
        Set<ComponentKey> keys = new LinkedHashSet<>();
        for (EvidenceEntry entry : entries) {
            if (entry.type() != EvidenceType.FINDING_OPENED) {
                continue;
            }
            Object deploy = entry.subject().get("deploy");
            Object position = entry.subject().get("component");
            if (deploy instanceof String text && position instanceof Number number) {
                try {
                    keys.add(new ComponentKey(UUID.fromString(text), Math.toIntExact(number.longValue())));
                } catch (IllegalArgumentException | ArithmeticException e) {
                    // not a component: of() refuses the entry
                }
            }
        }
        return keys;
    }

    /** The history so far, entry by entry. */
    private static final class History {

        private final Function<String, String> names;
        private final BiFunction<UUID, Integer, String> purls;
        private final List<DeployRecord> deploys = new ArrayList<>();
        private final Map<UUID, DeployRecord> deploysById = new HashMap<>();
        private final List<UploadGapRecord> uploadGaps = new ArrayList<>();
        private final Map<UUID, Finding> findings = new LinkedHashMap<>();

        History(Function<String, String> names, BiFunction<UUID, Integer, String> purls) {
            this.names = names;
            this.purls = purls;
        }

        void add(EvidenceEntry entry) {
            Map<String, Object> subject = entry.subject();
            switch (entry.type()) {
                case DEPLOY -> {
                    DeployRecord deploy = new DeployRecord(ref(entry), uuid(subject, "deploy"),
                            uuid(subject, "service"), text(subject, "serviceName"), text(subject, "environment"),
                            text(subject, "event"), text(subject, "commit"), instant(subject, "reportedAt"),
                            artefact(entry, "metadata"), artefact(entry, "sbom"), artefact(entry, "report"),
                            number(subject, "components"), number(subject, "componentsWithPurl"));
                    deploys.add(deploy);
                    deploysById.putIfAbsent(deploy.deploy(), deploy);
                }
                case UPLOAD_GAP_REPORTED -> uploadGaps.add(new UploadGapRecord(ref(entry), uuid(subject, "service"),
                        text(subject, "environment"), text(subject, "event"), text(subject, "commit"),
                        instant(subject, "failedAt"), text(subject, "reason")));
                case FINDING_OPENED -> open(entry, subject);
                case NOT_AFFECTED_RECORDED -> {
                    Finding finding = findings.get(uuid(subject, "finding"));
                    if (finding != null) {
                        finding.notAffected.add(new NotAffectedRecord(ref(entry), uuid(subject, "deploy"),
                                artefact(entry, "report"), Math.toIntExact(number(subject, "reportFinding"))));
                    }
                }
                case ALERT_SENT -> {
                    UUID message = uuid(subject, "message");
                    String recipient = text(subject, "recipient");
                    String delivery = text(subject, "delivery");
                    for (Object item : (List<?>) subject.get("findings")) {
                        Map<?, ?> listed = (Map<?, ?>) item;
                        Finding finding = findings.get(UUID.fromString((String) listed.get("finding")));
                        if (finding != null) {
                            finding.alerts.add(new AlertRecord(ref(entry), message, recipient,
                                    names.apply(recipient), (String) listed.get("reason"), delivery));
                        }
                    }
                }
                case ALERT_ACKNOWLEDGED -> {
                    Finding finding = findings.get(uuid(subject, "finding"));
                    if (finding != null && finding.acknowledged == null) {
                        finding.acknowledged = new AckRecord(ref(entry), uuid(subject, "message"), entry.actor(),
                                names.apply(entry.actor()));
                    }
                }
                case FIXED, REMOVED, NOT_APPLICABLE -> {
                    Finding finding = findings.get(uuid(subject, "finding"));
                    if (finding != null && finding.closed == null) {
                        UUID deploy = uuid(subject, "deploy");
                        DeployRecord closing = deploysById.get(deploy);
                        if (closing == null) {
                            throw new IllegalStateException("closing deploy not in the chain");
                        }
                        finding.closed = new CloseRecord(ref(entry), entry.type().wireName(), deploy,
                                closing.entry().recordedAt());
                    }
                }
                default -> {
                    // source_snapshot and source_unavailable belong to the system chain, export to a dossier.
                }
            }
        }

        private void open(EvidenceEntry entry, Map<String, Object> subject) {
            UUID id = uuid(subject, "finding");
            UUID deploy = uuid(subject, "deploy");
            DeployRecord opening = deploysById.get(deploy);
            if (opening == null) {
                throw new IllegalStateException("opening deploy not in the chain");
            }
            int position = Math.toIntExact(number(subject, "component"));
            List<String> ids = new ArrayList<>();
            for (Object item : (List<?>) subject.get("vulnerability")) {
                ids.add((String) item);
            }
            List<BasisRef> basis = new ArrayList<>();
            for (Object item : (List<?>) subject.get("basis")) {
                Map<?, ?> pointer = (Map<?, ?>) item;
                basis.add(new BasisRef((String) pointer.get("source"), (String) pointer.get("record"),
                        ((Number) pointer.get("systemSeq")).longValue()));
            }
            Finding finding = new Finding(id, uuid(subject, "service"), opening.serviceName(),
                    Objects.requireNonNull(text(subject, "environment"), "environment"), List.copyOf(ids),
                    (Boolean) subject.get("idsCut"), new ComponentRef(deploy, position, purls.apply(deploy, position)),
                    ref(entry), (Boolean) subject.get("exploited"), List.copyOf(basis));
            findings.putIfAbsent(id, finding);
        }

        List<FindingRecord> findings() {
            List<FindingRecord> records = new ArrayList<>();
            for (Finding finding : findings.values()) {
                ClockRecord clock = EvidenceClock.of(finding.opened.recordedAt(), finding.alerts,
                        finding.acknowledged, finding.closed);
                records.add(new FindingRecord(finding.id, finding.service, finding.serviceName, finding.environment,
                        finding.ids, finding.idsCut, finding.component, finding.opened, finding.exploitedAtOpen,
                        finding.basis, finding.notAffected, finding.alerts, finding.acknowledged, finding.closed,
                        clock, null));
            }
            return records;
        }
    }

    /** One finding as the chain opened it, and the events read for it so far. */
    private static final class Finding {

        final UUID id;
        final UUID service;
        final String serviceName;
        final String environment;
        final List<String> ids;
        final boolean idsCut;
        final ComponentRef component;
        final EntryRef opened;
        final boolean exploitedAtOpen;
        final List<BasisRef> basis;
        final List<NotAffectedRecord> notAffected = new ArrayList<>();
        final List<AlertRecord> alerts = new ArrayList<>();
        AckRecord acknowledged;
        CloseRecord closed;

        Finding(UUID id, UUID service, String serviceName, String environment, List<String> ids, boolean idsCut,
                ComponentRef component, EntryRef opened, boolean exploitedAtOpen, List<BasisRef> basis) {
            this.id = id;
            this.service = service;
            this.serviceName = serviceName;
            this.environment = environment;
            this.ids = ids;
            this.idsCut = idsCut;
            this.component = component;
            this.opened = opened;
            this.exploitedAtOpen = exploitedAtOpen;
            this.basis = basis;
        }
    }

    private static EntryRef ref(EvidenceEntry entry) {
        return new EntryRef(entry.chainId(), entry.seq(), entry.hash(), entry.recordedAt());
    }

    private static UUID uuid(Map<String, Object> subject, String key) {
        return UUID.fromString((String) Objects.requireNonNull(subject.get(key), key));
    }

    private static String text(Map<String, Object> subject, String key) {
        return (String) subject.get(key);
    }

    /** An evidence time, written {@code uuuu-MM-dd'T'HH:mm:ss.SSS'Z'}, or null. */
    private static Instant instant(Map<String, Object> subject, String key) {
        String text = (String) subject.get(key);
        return text == null ? null : Instant.parse(text);
    }

    /** A number of the subject: a {@link Long} once read back from the canonical text. */
    private static long number(Map<String, Object> subject, String key) {
        return ((Number) Objects.requireNonNull(subject.get(key), key)).longValue();
    }

    /** The SHA-256 of the entry's artefact with that name, or null when it has none. */
    private static String artefact(EvidenceEntry entry, String name) {
        for (ArtefactRef artefact : entry.artefacts()) {
            if (artefact.name().equals(name)) {
                return artefact.sha256();
            }
        }
        return null;
    }
}
