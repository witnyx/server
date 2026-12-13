package com.witnyx.cloud.radar;

import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ledger.KnownWhen;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.PackageKey;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Records whether a later deploy fixed an open finding or removed its component (spec sections 5 and 11; plan C3,
 * rulings 3 and 8). It walks the tenant's production {@code deploy} events recorded after its cursor
 * ({@link RadarProgress}), in evidence order, in pages, and handles each deploy in one scope of its own. For each open
 * finding of the deploy's service and environment that was opened from an earlier deploy (the opening deploy's
 * evidence seq is lower):
 * <ul>
 *   <li>no component of the deploy has the finding's package key: one {@code removed} entry;</li>
 *   <li>components have it, and {@link KnownWhenService} says no vulnerability affecting any of their versions
 *       (each with the epoch its package URL was stored with) shares an identifier with the finding (compared
 *       exactly, as the radar joins them): one {@code fixed} entry. A version affected only by another
 *       vulnerability counts as fixed; the radar opens a finding of its own for that one. But when one of those
 *       components still has the version the finding was opened on, as the package URLs name it (their epoch
 *       qualifier aside), the deploy fixed nothing: the ledger no longer reads that version as affected, for
 *       instance since the entry that matched it is for another distribution release (issue #16). That is one
 *       {@code not_applicable} entry instead;</li>
 *   <li>otherwise, or when such a component has no version to ask about, nothing.</li>
 * </ul>
 * The entry names the finding and the deploy, and the finding is closed with that entry's seq at the deploy's
 * {@code received_at}, not at the time of the run. The cursor moves past the deploy in the same transaction, so a
 * deploy whose work fails is done again in full by the next run. A closed finding is never reopened here: the
 * vulnerability coming back is the radar's to open as a new finding. {@code release} events and deploys outside
 * {@code witnyx.ledger.production-environments} are never read. Nothing is logged: the result's counts go into
 * the job's summary line.
 */
@Service
public class Remediation {

    /** The most deploys read at once; each is still processed in a transaction of its own. */
    static final int PAGE_SIZE = 1000;

    private static final String ACTOR = "system";
    private static final String FIXED = EvidenceType.FIXED.wireName();
    private static final String REMOVED = EvidenceType.REMOVED.wireName();
    private static final String NOT_APPLICABLE = EvidenceType.NOT_APPLICABLE.wireName();

    private final ProductionDeploys deploys;
    private final FindingStore findings;
    private final KnownWhenService knownWhen;
    private final EvidenceLog evidence;
    private final TenantDirectory directory;
    private final TenantScope scope;
    private final RadarProgress progress;
    private final List<String> environments;
    private final int pageSize;

    @Autowired
    public Remediation(ProductionDeploys deploys, FindingStore findings, KnownWhenService knownWhen,
                       EvidenceLog evidence, TenantDirectory directory, TenantScope scope, RadarProgress progress,
                       LedgerProperties ledger) {
        this(deploys, findings, knownWhen, evidence, directory, scope, progress, ledger, PAGE_SIZE);
    }

    /** As the public constructor, with a smaller page; tests use it to cross a page boundary. */
    Remediation(ProductionDeploys deploys, FindingStore findings, KnownWhenService knownWhen, EvidenceLog evidence,
                TenantDirectory directory, TenantScope scope, RadarProgress progress, LedgerProperties ledger,
                int pageSize) {
        this.deploys = deploys;
        this.findings = findings;
        this.knownWhen = knownWhen;
        this.evidence = evidence;
        this.directory = directory;
        this.scope = scope;
        this.progress = progress;
        this.environments = ledger.productionEnvironments();
        this.pageSize = pageSize;
    }

    /**
     * Processes the tenant's production deploys recorded since the last run, each in a scope of its own (ruling 3).
     * A failure stops the tenant's run: the deploys processed before it stay recorded, and the failed one, entries
     * and cursor move together, is rolled back.
     *
     * @throws IllegalArgumentException for an unknown tenant
     */
    public RemediationResult processTenant(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        TenantInfo info = directory.tenant(tenant).orElseThrow(() -> new IllegalArgumentException("unknown tenant"));
        Counts total = new Counts();
        long cursor = progress.deploySeq(tenant);
        List<ProductionDeploy> page;
        do {
            page = deploys.after(tenant, cursor, environments, pageSize);
            for (ProductionDeploy deploy : page) {
                total.add(scope.call(tenant, () -> process(tenant, info.evidenceChainId(), deploy)));
                cursor = deploy.evidenceSeq();
            }
        } while (page.size() == pageSize);
        return total.result();
    }

    private Counts process(UUID tenant, long chain, ProductionDeploy deploy) {
        Counts counts = new Counts();
        counts.deploys = 1;
        List<Finding> open = findings.open(tenant, deploy.serviceId(), deploy.environment());
        if (!open.isEmpty()) {
            Map<String, List<Deployed>> deployed = byPackage(deploys.components(tenant, deploy.deployId()));
            Map<UUID, Long> openingSeqs = new HashMap<>();
            // by the package URL as stored: Purl's equality leaves the epoch out
            Map<String, KnownWhen> answers = new HashMap<>();
            Map<ComponentKey, String> openingPurls = null;
            for (Finding finding : open) {
                long openingSeq = openingSeqs.computeIfAbsent(finding.openedDeploy(),
                        opening -> deploys.evidenceSeq(tenant, opening).orElseThrow());
                if (openingSeq >= deploy.evidenceSeq()) {
                    continue; // opened from this deploy, or from a later one
                }
                List<Deployed> components = deployed.get(finding.packageKey());
                String closedAs = closedAs(finding, components, answers);
                if (FIXED.equals(closedAs)) {
                    if (openingPurls == null) {
                        openingPurls = deploys.purls(tenant, open.stream()
                                .map(f -> new ComponentKey(f.openedDeploy(), f.openedComponent())).toList());
                    }
                    if (runsTheOpeningVersion(components,
                            openingPurls.get(new ComponentKey(finding.openedDeploy(), finding.openedComponent())))) {
                        closedAs = NOT_APPLICABLE;
                    }
                }
                if (closedAs != null) {
                    close(tenant, chain, deploy, finding, closedAs);
                    if (closedAs.equals(FIXED)) {
                        counts.fixed++;
                    } else if (closedAs.equals(REMOVED)) {
                        counts.removed++;
                    } else {
                        counts.notApplicable++;
                    }
                }
            }
        }
        progress.advance(tenant, deploy.evidenceSeq());
        return counts;
    }

    /**
     * {@code removed}, {@code fixed}, or null when a deployed version is still affected or has no version to ask
     * about.
     *
     * @param components the deploy's components with the finding's package key, or null when it has none
     */
    private String closedAs(Finding finding, List<Deployed> components, Map<String, KnownWhen> answers) {
        if (components == null) {
            return REMOVED;
        }
        for (Deployed component : components) {
            Purl purl = component.purl();
            if (purl.version() == null || purl.version().isBlank()) {
                return null;
            }
            KnownWhen answer = answers.computeIfAbsent(component.stored(),
                    stored -> knownWhen.knownWhen(purl, PurlQualifiers.parse(stored)));
            for (Vulnerability vulnerability : answer.vulnerabilities()) {
                if (!Collections.disjoint(vulnerability.ids(), finding.ids())) {
                    return null;
                }
            }
        }
        return FIXED;
    }

    /**
     * Whether one of the components still has the version the finding was opened on, as the package URLs name it:
     * without their {@code epoch} qualifier, which a package URL stored before issue #10 left out whatever its SBOM
     * said. So a change of epoch alone, or of how the version is stored, is never called fixed. False when the
     * opening component's package URL is not known.
     *
     * @param opening the opening component's package URL as stored, or null
     */
    private static boolean runsTheOpeningVersion(List<Deployed> components, String opening) {
        Optional<String> version = opening == null ? Optional.empty() : Purl.tryParse(opening).map(Purl::version);
        return version.isPresent()
                && components.stream().anyMatch(component -> version.get().equals(component.purl().version()));
    }

    /**
     * Appends {@code fixed}, {@code removed} or {@code not_applicable} and closes the finding at the deploy's
     * {@code received_at}.
     */
    private void close(UUID tenant, long chain, ProductionDeploy deploy, Finding finding, String closedAs) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("finding", finding.id().toString());
        subject.put("deploy", deploy.deployId().toString());
        EvidenceType type = EvidenceType.fromWireName(closedAs);
        EvidenceEntry entry = evidence.append(chain, type, subject, List.of(), ACTOR);
        findings.close(tenant, finding.id(), closedAs, deploy.deployId(), entry.seq(), deploy.receivedAt());
    }

    /**
     * The deploy's components by package key. A package URL that does not parse, or gives no package key, names no
     * package, as it gave no finding.
     */
    private static Map<String, List<Deployed>> byPackage(List<DeployComponent> components) {
        Map<String, List<Deployed>> byPackage = new HashMap<>();
        for (DeployComponent component : components) {
            Purl.tryParse(component.purl()).ifPresent(purl -> PackageKey.of(purl).ifPresent(key -> byPackage
                    .computeIfAbsent(key, k -> new ArrayList<>()).add(new Deployed(component.purl(), purl))));
        }
        return byPackage;
    }

    /** A deployed component's package URL as stored, with the epoch it may carry, and as parsed. */
    private record Deployed(String stored, Purl purl) {
    }

    /** The counts of one deploy, and of the whole run. */
    private static final class Counts {
        int deploys;
        int fixed;
        int removed;
        int notApplicable;

        void add(Counts other) {
            deploys += other.deploys;
            fixed += other.fixed;
            removed += other.removed;
            notApplicable += other.notApplicable;
        }

        RemediationResult result() {
            return new RemediationResult(deploys, fixed, removed, notApplicable);
        }
    }
}
