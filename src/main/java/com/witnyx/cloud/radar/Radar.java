package com.witnyx.cloud.radar;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ledger.KnownWhen;
import com.witnyx.cloud.ledger.KnownWhen.Sighting;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.PackageKey;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Matches each service's current production SBOM against the ledger (spec section 5; plan C3, rulings 1, 3, 5, 6
 * and 7). For each service and each environment in {@code witnyx.ledger.production-environments}, it reads the
 * latest {@code deploy} event ({@link ProductionDeploys#latest}), and then, in one scope per deploy:
 * <ol>
 *   <li>asks {@link KnownWhenService} about each component with a versioned package URL, with the epoch the
 *       package URL was stored with. A component whose package URL does not parse, has no version or gives no
 *       package key is skipped and counted;</li>
 *   <li>joins each vulnerability that affects the component to every open finding of the same service,
 *       environment and package key that shares an identifier with it (exactly, as the ledger groups them), or
 *       opens a finding with a {@code finding_opened} entry. A closed finding is never joined: the vulnerability
 *       coming back opens a new one. A vulnerability can share identifiers with two open findings when the ledger
 *       came to group their records later, as Debian's record and its advisory once the CVE in their
 *       {@code upstream} was read (issue #17). Both stay open, and are never merged: findings are evidence;</li>
 *   <li>marks each open finding it joined exploited the first time its vulnerability has an exploited sighting.
 *       That writes no entry: the sighting is already in the ledger, and the next alert reports it;</li>
 *   <li>records one {@code not_affected_recorded} entry for each open finding of the service and environment that
 *       an approved decision in the deploy's own report marks not affected, and moves the finding's mark to that
 *       deploy. A decision applies when its package URL gives the finding's package key and its identifier, or one
 *       of its aliases, is one of the finding's, ignoring case as the core does.</li>
 * </ol>
 * Evidence subjects name a component by its deploy and position only: the package URL stays in the stored SBOM,
 * and the names in a report stay in the stored report. Nothing from an SBOM or a report goes into a log line. A
 * report that cannot be read gives no decision and never stops the matching.
 */
@Service
public class Radar {

    /** The most identifiers a finding keeps (ruling 5). */
    static final int MAX_IDS = 50;
    /** The most sightings a {@code finding_opened} entry names as its basis (ruling 6). */
    static final int MAX_BASIS = 10;

    private static final Logger LOG = LoggerFactory.getLogger(Radar.class);
    private static final String ACTOR = "system";
    /** The sources whose sightings carry package ranges: only they decide that a version is affected. */
    private static final Set<String> RANGED = Set.of("osv", "ghsa");

    private final ProductionDeploys deploys;
    private final FindingStore findings;
    private final KnownWhenService knownWhen;
    private final EvidenceLog evidence;
    private final TenantDirectory directory;
    private final TenantScope scope;
    private final ArtefactStore artefacts;
    private final List<String> environments;

    public Radar(ProductionDeploys deploys, FindingStore findings, KnownWhenService knownWhen, EvidenceLog evidence,
                 TenantDirectory directory, TenantScope scope, ArtefactStore artefacts, LedgerProperties ledger) {
        this.deploys = deploys;
        this.findings = findings;
        this.knownWhen = knownWhen;
        this.evidence = evidence;
        this.directory = directory;
        this.scope = scope;
        this.artefacts = artefacts;
        this.environments = ledger.productionEnvironments();
    }

    /**
     * Matches the tenant's latest production deploys, each in a scope of its own (ruling 3). A failure stops the
     * tenant's run; the deploys matched before it stay recorded.
     *
     * @throws IllegalArgumentException for an unknown tenant
     */
    public RadarResult matchTenant(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        TenantInfo info = directory.tenant(tenant).orElseThrow(() -> new IllegalArgumentException("unknown tenant"));
        Counts total = new Counts();
        for (ProductionDeploy deploy : deploys.latest(tenant, environments)) {
            // The report is read before the scope opens, so no transaction waits on the disk.
            List<Decision> decisions = decisions(deploy);
            total.add(scope.call(tenant, () -> match(tenant, info.evidenceChainId(), deploy, decisions)));
        }
        return total.result();
    }

    private Counts match(UUID tenant, long chain, ProductionDeploy deploy, List<Decision> decisions) {
        Counts counts = new Counts();
        counts.deploys = 1;
        List<Finding> open = new ArrayList<>(findings.open(tenant, deploy.serviceId(), deploy.environment()));
        for (DeployComponent component : deploys.components(tenant, deploy.deployId())) {
            Optional<Purl> purl = Purl.tryParse(component.purl()).filter(Radar::hasVersion);
            Optional<String> packageKey = purl.flatMap(PackageKey::of);
            if (packageKey.isEmpty()) {
                counts.skipped++;
                continue;
            }
            counts.components++;
            KnownWhen answer = knownWhen.knownWhen(purl.get(), PurlQualifiers.parse(component.purl()));
            for (Vulnerability vulnerability : answer.vulnerabilities()) {
                List<Integer> joined = joined(open, packageKey.get(), vulnerability);
                if (joined.isEmpty()) {
                    open.add(openFinding(tenant, chain, deploy, component, packageKey.get(), vulnerability));
                    counts.opened++;
                    continue;
                }
                Sighting exploited = vulnerability.exploited();
                for (int index : joined) {
                    Finding finding = open.get(index);
                    if (exploited != null && finding.exploitedAsOf() == null) {
                        findings.markExploited(tenant, finding.id(), exploited.asOf(), exploited.source());
                        open.set(index, findings.find(tenant, finding.id()).orElseThrow());
                        counts.newlyExploited++;
                    }
                }
            }
        }
        for (Finding finding : open) {
            if (deploy.deployId().equals(finding.notAffectedDeploy())) {
                continue;
            }
            Decision decision = decision(decisions, finding);
            if (decision != null) {
                EvidenceEntry entry = evidence.append(chain, EvidenceType.NOT_AFFECTED_RECORDED,
                        notAffectedSubject(finding, deploy, decision),
                        List.of(new ArtefactRef("report", deploy.reportSha256())), ACTOR);
                findings.markNotAffected(tenant, finding.id(), deploy.deployId(), entry.seq());
                counts.notAffected++;
            }
        }
        return counts;
    }

    /** Appends {@code finding_opened} and adds the finding with that entry's seq and time. */
    private Finding openFinding(UUID tenant, long chain, ProductionDeploy deploy, DeployComponent component,
                                String packageKey, Vulnerability vulnerability) {
        List<String> all = List.copyOf(new TreeSet<>(vulnerability.ids()));
        List<String> ids = List.copyOf(all.subList(0, Math.min(all.size(), MAX_IDS)));
        Sighting exploited = vulnerability.exploited();
        UUID id = UUID.randomUUID();
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("finding", id.toString());
        subject.put("service", deploy.serviceId().toString());
        subject.put("environment", deploy.environment());
        subject.put("deploy", deploy.deployId().toString());
        subject.put("component", component.position());
        subject.put("vulnerability", ids);
        subject.put("idsCut", all.size() > MAX_IDS);
        subject.put("exploited", exploited != null);
        subject.put("basis", basis(vulnerability));
        EvidenceEntry entry = evidence.append(chain, EvidenceType.FINDING_OPENED, subject, List.of(), ACTOR);
        Finding finding = new Finding(id, tenant, deploy.serviceId(), deploy.environment(), packageKey, ids,
                deploy.deployId(), component.position(), entry.seq(), entry.recordedAt(),
                exploited == null ? null : exploited.asOf(), exploited == null ? null : exploited.source(),
                null, null, null, null, null, null, null, null, null);
        findings.insert(finding);
        return finding;
    }

    /**
     * What a {@code finding_opened} entry cites (ruling 6): the vulnerability's sightings from the ranged sources,
     * in its order, as {@code {source, record, systemSeq}}, at most {@link #MAX_BASIS}.
     */
    static List<Map<String, Object>> basis(Vulnerability vulnerability) {
        List<Map<String, Object>> basis = new ArrayList<>();
        for (Sighting sighting : vulnerability.listed()) {
            if (basis.size() == MAX_BASIS) {
                break;
            }
            if (RANGED.contains(sighting.source())) {
                Map<String, Object> pointer = new LinkedHashMap<>();
                pointer.put("source", sighting.source());
                pointer.put("record", sighting.recordId());
                pointer.put("systemSeq", sighting.systemSeq());
                basis.add(pointer);
            }
        }
        return basis;
    }

    private static Map<String, Object> notAffectedSubject(Finding finding, ProductionDeploy deploy,
                                                          Decision decision) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("finding", finding.id().toString());
        subject.put("deploy", deploy.deployId().toString());
        subject.put("reportFinding", decision.index());
        return subject;
    }

    /** The indexes of the open findings of the package that share an identifier with the vulnerability, in order. */
    private static List<Integer> joined(List<Finding> open, String packageKey, Vulnerability vulnerability) {
        List<Integer> joined = new ArrayList<>();
        for (int i = 0; i < open.size(); i++) {
            Finding finding = open.get(i);
            if (finding.packageKey().equals(packageKey) && !Collections.disjoint(finding.ids(), vulnerability.ids())) {
                joined.add(i);
            }
        }
        return joined;
    }

    /**
     * The approved decisions of the deploy's stored report whose package URL gives a package key, in report order.
     * A report that does not parse gives none (see {@link ReportNotAffected}). Nor does a report that cannot be read
     * for any other reason: missing from the store, corrupted, or failing the store's hash check. That is one warning
     * with fixed words, the deploy's ID and the exception's class name, and the deploy is still matched: a tenant
     * whose matching stopped would hide every finding, which is worse than one alert too many.
     */
    private List<Decision> decisions(ProductionDeploy deploy) {
        if (deploy.reportSha256() == null) {
            return List.of();
        }
        List<NotAffected> approved;
        try {
            Optional<byte[]> report = artefacts.get(deploy.reportSha256());
            if (report.isEmpty()) {
                LOG.warn("radar: the report of deploy {} is not in the store; no not-affected decision is read",
                        deploy.deployId());
                return List.of();
            }
            approved = ReportNotAffected.read(report.get());
        } catch (RuntimeException e) {
            // The class name only: a message can name a path, and nothing from a report goes into a log line.
            LOG.warn("radar: the report of deploy {} could not be read ({}); no not-affected decision is read",
                    deploy.deployId(), e.getClass().getName());
            return List.of();
        }
        List<Decision> decisions = new ArrayList<>();
        for (NotAffected notAffected : approved) {
            Purl.tryParse(notAffected.purl()).flatMap(PackageKey::of)
                    .ifPresent(key -> decisions.add(new Decision(notAffected.index(), key, notAffected.ids())));
        }
        return decisions;
    }

    /** The first decision about the finding's package that names one of its identifiers, or null. */
    private static Decision decision(List<Decision> decisions, Finding finding) {
        for (Decision decision : decisions) {
            if (decision.packageKey().equals(finding.packageKey()) && namesOneOf(decision.ids(), finding.ids())) {
                return decision;
            }
        }
        return null;
    }

    /** True when an identifier of {@code a} equals one of {@code b}, ignoring case. */
    private static boolean namesOneOf(List<String> a, List<String> b) {
        for (String x : a) {
            for (String y : b) {
                if (x.equalsIgnoreCase(y)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasVersion(Purl purl) {
        return purl.version() != null && !purl.version().isBlank();
    }

    /** An approved decision of a report: its index in the report's findings, its package key and identifiers. */
    private record Decision(int index, String packageKey, List<String> ids) {
    }

    /** The counts of one deploy, and of the whole run. */
    private static final class Counts {
        int deploys;
        int components;
        int skipped;
        int opened;
        int notAffected;
        int newlyExploited;

        void add(Counts other) {
            deploys += other.deploys;
            components += other.components;
            skipped += other.skipped;
            opened += other.opened;
            notAffected += other.notAffected;
            newlyExploited += other.newlyExploited;
        }

        RadarResult result() {
            return new RadarResult(deploys, components, skipped, opened, notAffected, newlyExploited);
        }
    }
}
