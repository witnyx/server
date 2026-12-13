package com.witnyx.cloud.ledger;

import com.witnyx.cloud.ledger.KnownWhen.Sighting;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.core.feeds.osv.DistroRelease;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

/**
 * Known-when for a {@code purl@version} (spec section 6.3): "the earliest observation per source whose ranges include
 * the version, plus the earliest observation marking it exploited. The grade is always shown." The rules, in order:
 * <ol>
 *   <li><b>Which vulnerabilities.</b> Only the sources with package ranges decide which vulnerabilities affect the
 *       version: the {@code osv} and {@code ghsa} observations about the purl's package key ({@link PackageKey#of})
 *       whose {@code affected} includes the version ({@link AffectedMatcher#affects}, ruling 26). Each one is judged
 *       on its own range, so an old version of a GitHub advisory can list a version that today's OSV record no
 *       longer does. A purl with no package key has no vulnerabilities. The version is the one rpm or dpkg compares
 *       ({@link PurlQualifiers#fullVersion}): an {@code epoch} qualifier goes in front of an rpm or deb version
 *       that has none of its own, as OSV writes it in the ranges (issue #10).</li>
 *   <li><b>Which entries.</b> For rpm, deb and apk packages the package key leaves out the distribution, so the
 *       records of every release of every distribution of a package meet under one key. When witnyx-core knows the
 *       package's distribution ({@link DistroRelease#of}: from its {@code distro} qualifier, else its namespace),
 *       the ranged rows are read by the core's rule on each row's ecosystem before any range is compared
 *       (issue #16). A row for another distribution, or for other releases of the package's own, is left out. Of the
 *       rows of one record (its source and record ID), those for the release itself are read when there are any,
 *       else its variants (Ubuntu Pro, a Red Hat channel of the release), else the rest ({@link DistroRelease#read}).
 *       The rows are taken by record, not by stored document: a later version of a record stores only the entries
 *       that changed. A row without an ecosystem, stored before the column, is read as before.</li>
 *   <li><b>One vulnerability, several records.</b> Those observations whose identifiers overlap are one
 *       vulnerability, and so are observations linked through others: when A shares an identifier with C, and C
 *       with B, then A, B and C are one. The identifiers are {@link Observation#identifiers()}: the record ID, the
 *       aliases, and the CVE and GitHub advisory a distribution record names in {@code upstream} when they name one
 *       flaw (issue #17). So Debian's DEBIAN-CVE-2023-4911 and its advisory DSA-5514-1, which name CVE-2023-4911
 *       there and nowhere else, are one vulnerability shown with the CVE. The CVEs of an advisory that fixes several
 *       flaws are not identifiers: they would join unrelated flaws.</li>
 *   <li><b>The other sources join by identifier.</b> The {@code cisa-kev}, {@code enisa-kev}, {@code euvd} and
 *       {@code nvd} observations that share an identifier with a vulnerability's ranged observations join it; they
 *       have no ranges, so this is how they count. The identifiers of every vulnerability are looked up at once. An
 *       {@code osv} or {@code ghsa} observation found this way never joins: it is about another package, or its range
 *       does not include the version. A joined observation's own aliases are added to the identifiers shown, but
 *       nothing is looked up through them: the join is done once. Following aliases of aliases drifts to other
 *       vulnerabilities, for example from an EUVD record that names a second CVE to that CVE's KEV listing. An
 *       observation that shares identifiers with two vulnerabilities joins both and does not merge them.</li>
 *   <li><b>Several flaws.</b> The CVEs of an advisory that fixes several flaws
 *       ({@link Observation#exploitedLookups()}) are looked up too, for the exploited lists only. A {@code cisa-kev}
 *       or {@code enisa-kev} observation that shares only such a CVE with a vulnerability counts for its exploited
 *       sighting, which keeps the CVE as its record ID, and for nothing else: it is not listed, and its identifiers
 *       are not shown, because that CVE's listing is not when the advisory was known. {@code euvd} and {@code nvd}
 *       observations do not join this way.</li>
 *   <li><b>Listed.</b> For each source, the earliest of the vulnerability's observations from it: by {@code as_of},
 *       then by row ID (the row written first), whatever the grade. So a reconstructed date earlier than an observed
 *       one wins, and its grade says it is reconstructed. That gives one sighting per source, in the order
 *       {@code cisa-kev}, {@code enisa-kev}, {@code euvd}, {@code osv}, {@code ghsa}, {@code nvd}; a source with no
 *       observation is absent.</li>
 *   <li><b>Exploited.</b> The earliest observation, in the same order, from {@code cisa-kev} or {@code enisa-kev}
 *       that marks the vulnerability exploited, of any grade, among those that joined it and those that share one
 *       of its several-flaw CVEs; null when there is none. An ENISA-only listing counts.
 *       EUVD's own exploited date is not a third source, because it comes from ENISA's list (ruling 27).</li>
 *   <li><b>Order.</b> Vulnerabilities by their earliest listed {@code as_of}, then by their identifiers, sorted and
 *       compared one by one.</li>
 * </ol>
 * Every sighting carries its grade, the SHA-256 of the stored document it was derived from, its history reference
 * (for a reconstructed date) and the system-chain entry that recorded the document. So the dossier can cite each
 * date, and anyone can check it against the archived and anchored bytes.
 */
@Service
public class KnownWhenService {

    /** The sources whose observations carry package ranges. */
    private static final Set<String> RANGED = Set.of("osv", "ghsa");
    /** The sources that join a vulnerability through its identifiers. */
    private static final Set<String> JOINED = Set.of("cisa-kev", "enisa-kev", "euvd", "nvd");
    /** The exploited lists (ruling 27). */
    private static final Set<String> EXPLOITED = Set.of("cisa-kev", "enisa-kev");
    /** The order of a vulnerability's sightings. */
    private static final List<String> SOURCE_ORDER = List.of("cisa-kev", "enisa-kev", "euvd", "osv", "ghsa", "nvd");

    /** By {@code as_of}, then by row ID: the order {@link LedgerStore} answers in. */
    private static final Comparator<StoredObservation> EARLIEST = Comparator
            .comparing((StoredObservation row) -> row.observation().asOf())
            .thenComparingLong(StoredObservation::id);

    private static final Comparator<Vulnerability> VULNERABILITY_ORDER = Comparator
            .comparing(KnownWhenService::firstListed)
            .thenComparing(Vulnerability::ids, KnownWhenService::compareIds);

    private final LedgerStore ledger;

    public KnownWhenService(LedgerStore ledger) {
        this.ledger = Objects.requireNonNull(ledger, "ledger");
    }

    /**
     * Known-when for {@code purl}, from the ledger tables: {@link #compute} with {@link LedgerStore#byPackage} and
     * {@link LedgerStore#byIdentifiers}. A purl with no package key reads nothing.
     *
     * @param qualifiers the qualifiers of the package URL as it was written or stored, which {@link Purl} leaves
     *                   out: {@code PurlQualifiers.parse} of that text
     * @throws IllegalArgumentException when the purl has no version
     */
    public KnownWhen knownWhen(Purl purl, PurlQualifiers qualifiers) {
        requireVersion(purl);
        Objects.requireNonNull(qualifiers, "qualifiers");
        Optional<String> packageKey = PackageKey.of(purl);
        if (packageKey.isEmpty()) {
            return new KnownWhen(purl.canonical(), List.of());
        }
        return compute(purl, qualifiers, ledger.byPackage(packageKey.get()), ledger::byIdentifiers);
    }

    /**
     * Known-when for {@code purl} under the rules above, without the database.
     *
     * @param qualifiers          as for {@link #knownWhen}
     * @param packageObservations the observations about the purl's package key, as {@link LedgerStore#byPackage}
     *                            gives them; others are ignored
     * @param byIdentifiers       the observations whose record ID or any alias is one of the given identifiers, as
     *                            {@link LedgerStore#byIdentifiers} gives them; called at most once, and not at all
     *                            when no range includes the version. It is asked about the ranged rows' identifiers
     *                            and exploited lookups
     * @throws IllegalArgumentException when the purl has no version
     */
    public static KnownWhen compute(Purl purl, PurlQualifiers qualifiers, List<StoredObservation> packageObservations,
                                    Function<Collection<String>, List<StoredObservation>> byIdentifiers) {
        requireVersion(purl);
        String version = Objects.requireNonNull(qualifiers, "qualifiers").fullVersion(purl);
        Objects.requireNonNull(packageObservations, "packageObservations");
        Objects.requireNonNull(byIdentifiers, "byIdentifiers");
        Optional<String> packageKey = PackageKey.of(purl);
        if (packageKey.isEmpty()) {
            return new KnownWhen(purl.canonical(), List.of());
        }
        List<Group> groups = new ArrayList<>();
        Optional<DistroRelease> release = DistroRelease.of(purl, qualifiers);
        for (StoredObservation row : entries(packageObservations, packageKey.get(), release)) {
            Observation observation = row.observation();
            if (AffectedMatcher.affects(observation.affected(), version, observation.packageKey())) {
                group(groups, row);
            }
        }
        if (groups.isEmpty()) {
            return new KnownWhen(purl.canonical(), List.of());
        }
        Set<String> identifiers = new TreeSet<>();
        for (Group group : groups) {
            identifiers.addAll(group.ranged);
            identifiers.addAll(group.lookups);
        }
        for (StoredObservation row : byIdentifiers.apply(Collections.unmodifiableSet(identifiers))) {
            Observation observation = row.observation();
            if (!JOINED.contains(observation.source())) {
                continue;
            }
            List<String> rowIdentifiers = observation.identifiers();
            for (Group group : groups) {
                if (!Collections.disjoint(group.ranged, rowIdentifiers)) {
                    group.join(row);
                } else if (EXPLOITED.contains(observation.source())
                        && !Collections.disjoint(group.lookups, rowIdentifiers)) {
                    group.exploitedOnly.add(row);
                }
            }
        }
        List<Vulnerability> vulnerabilities = new ArrayList<>(groups.size());
        for (Group group : groups) {
            vulnerabilities.add(group.vulnerability());
        }
        vulnerabilities.sort(VULNERABILITY_ORDER);
        return new KnownWhen(purl.canonical(), vulnerabilities);
    }

    /**
     * The ranged rows about the package key that the distribution rule reads for the package, in the order given:
     * every one when the distribution is not known, otherwise the rows without an ecosystem and those that
     * {@link DistroRelease#read} keeps of each record's rows.
     */
    private static List<StoredObservation> entries(List<StoredObservation> rows, String packageKey,
                                                   Optional<DistroRelease> release) {
        List<StoredObservation> ranged = rows.stream()
                .filter(row -> RANGED.contains(row.observation().source())
                        && packageKey.equals(row.observation().packageKey()))
                .toList();
        if (release.isEmpty()) {
            return ranged;
        }
        Map<List<String>, List<StoredObservation>> byRecord = new LinkedHashMap<>();
        for (StoredObservation row : ranged) {
            if (row.observation().ecosystem() != null) {
                byRecord.computeIfAbsent(List.of(row.observation().source(), row.observation().recordId()),
                        record -> new ArrayList<>()).add(row);
            }
        }
        // by identity: the core keeps the rows it is given, and a row's affected ranges can be long to hash
        Set<StoredObservation> read = Collections.newSetFromMap(new IdentityHashMap<>());
        for (List<StoredObservation> record : byRecord.values()) {
            read.addAll(release.get().read(record, row -> row.observation().ecosystem()));
        }
        return ranged.stream().filter(row -> row.observation().ecosystem() == null || read.contains(row)).toList();
    }

    private static void requireVersion(Purl purl) {
        Objects.requireNonNull(purl, "purl");
        if (purl.version() == null || purl.version().isBlank()) {
            throw new IllegalArgumentException("known-when needs a package URL with a version");
        }
    }

    /** Puts a ranged row into a new group with every group it shares an identifier with, which merges them. */
    private static void group(List<Group> groups, StoredObservation row) {
        Group merged = new Group();
        merged.add(row);
        List<String> identifiers = row.observation().identifiers();
        for (Iterator<Group> it = groups.iterator(); it.hasNext(); ) {
            Group group = it.next();
            if (!Collections.disjoint(group.ranged, identifiers)) {
                merged.absorb(group);
                it.remove();
            }
        }
        groups.add(merged);
    }

    private static Instant firstListed(Vulnerability vulnerability) {
        Instant first = null;
        for (Sighting sighting : vulnerability.listed()) {
            if (first == null || sighting.asOf().isBefore(first)) {
                first = sighting.asOf();
            }
        }
        return first;
    }

    private static int compareIds(List<String> a, List<String> b) {
        for (int i = 0; i < Math.min(a.size(), b.size()); i++) {
            int order = a.get(i).compareTo(b.get(i));
            if (order != 0) {
                return order;
            }
        }
        return Integer.compare(a.size(), b.size());
    }

    private static Sighting sighting(StoredObservation row) {
        Observation observation = row.observation();
        return new Sighting(observation.source(), observation.recordId(), observation.grade(), observation.asOf(),
                observation.artefactSha256(), observation.historyRef(), row.systemSeq());
    }

    /** One vulnerability while it is put together. */
    private static final class Group {

        /** The identifiers of its ranged rows: the other sources join through these only. */
        private final Set<String> ranged = new HashSet<>();
        /** The CVEs of its ranged rows' advisories for several flaws: looked up on the exploited lists only. */
        private final Set<String> lookups = new HashSet<>();
        /** Every identifier shown: the ranged rows' and the joined rows'. */
        private final Set<String> shown = new TreeSet<>();
        private final List<StoredObservation> rows = new ArrayList<>();
        /** Exploited-list rows that share only a lookup: they count for {@code exploited} and nothing else. */
        private final List<StoredObservation> exploitedOnly = new ArrayList<>();

        void add(StoredObservation row) {
            ranged.addAll(row.observation().identifiers());
            lookups.addAll(row.observation().exploitedLookups());
            join(row);
        }

        void absorb(Group other) {
            ranged.addAll(other.ranged);
            lookups.addAll(other.lookups);
            shown.addAll(other.shown);
            rows.addAll(other.rows);
        }

        void join(StoredObservation row) {
            shown.addAll(row.observation().identifiers());
            rows.add(row);
        }

        Vulnerability vulnerability() {
            Map<String, StoredObservation> earliest = new HashMap<>();
            for (StoredObservation row : rows) {
                earliest.merge(row.observation().source(), row, (a, b) -> EARLIEST.compare(a, b) <= 0 ? a : b);
            }
            StoredObservation exploited = null;
            for (List<StoredObservation> candidates : List.of(rows, exploitedOnly)) {
                for (StoredObservation row : candidates) {
                    Observation observation = row.observation();
                    if (observation.exploited() && EXPLOITED.contains(observation.source())
                            && (exploited == null || EARLIEST.compare(row, exploited) < 0)) {
                        exploited = row;
                    }
                }
            }
            List<Sighting> listed = new ArrayList<>();
            for (String source : SOURCE_ORDER) {
                StoredObservation row = earliest.get(source);
                if (row != null) {
                    listed.add(sighting(row));
                }
            }
            return new Vulnerability(List.copyOf(shown), listed, exploited == null ? null : sighting(exploited));
        }
    }
}
