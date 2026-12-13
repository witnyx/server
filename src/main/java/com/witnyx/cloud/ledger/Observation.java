package com.witnyx.cloud.ledger;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.core.feeds.osv.OsvVulnerability;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * One thing a source said about a vulnerability, at a time (spec section 6.3, ruling 25): a row of
 * {@code ledger_observations}. The constructor checks every value against the table's rules, so an insert never
 * fails on a value; messages are fixed text.
 *
 * @param source         the ledger source: one of {@link #SOURCES} (a snapshot source such as {@code kev-history}
 *                       maps to one of them)
 * @param grade          {@link #OBSERVED} (the source's own snapshot said it) or {@link #RECONSTRUCTED} (a history
 *                       says when it was said)
 * @param recordId       the source's ID of the record, such as a CVE or GHSA ID; it matches
 *                       {@code [A-Za-z][A-Za-z0-9._:-]{1,127}}, the table's check ({@link Identifiers#OSV_ID})
 * @param aliases        every ID of the record; each matches the same pattern. The constructor sorts them (by
 *                       {@link String#compareTo}), drops duplicates and adds {@code recordId}
 * @param packageKey     the package the observation is about ({@code <purl type>:<OSV package name>}, ruling 28), or
 *                       null when it is about no one package; never empty
 * @param affected       the OSV-style {@code versions} and {@code ranges} for {@code packageKey}, or null. It must be
 *                       in {@link CanonicalJson}'s value model, and no string or name may hold a NUL character,
 *                       which PostgreSQL's {@code jsonb} cannot store. The constructor keeps an unmodifiable copy with
 *                       sorted members and {@link Long} integers, as it reads back from the database
 * @param exploited      true when the source marks the vulnerability exploited
 * @param asOf           when the source said it: the snapshot's {@code recordedAt} or the history's date; cut to
 *                       milliseconds
 * @param artefactSha256 the stored document it was derived from
 * @param historyRef     where in a history it was found, such as {@code cisagov/kev-data@<commit>}; null for an
 *                       observed row, otherwise 1 to 300 characters
 * @param upstream       the CVE and GitHub advisory IDs of an OSV record's {@code upstream}, in OSV's order, each
 *                       once, as {@link #upstreamOf} keeps them (issue #17). Distribution records name their CVE
 *                       there, not in {@code aliases}. Empty for every source but {@code osv} and {@code ghsa}. It
 *                       keeps what OSV said: which of them are identifiers is decided when the row is read
 *                       ({@link #identifiers()}, {@link #exploitedLookups()})
 * @param ecosystem      the OSV entry's {@code package.ecosystem} as OSV wrote it, such as {@code AlmaLinux:8},
 *                       {@code Red Hat:enterprise_linux:8::baseos} or {@code Maven}, or null (issue #16). It says
 *                       which distribution and release an entry is for, so known-when can leave out the entries for
 *                       others. 1 to 200 characters, as {@link #ecosystemOf} keeps it; null for every source but
 *                       {@code osv} and {@code ghsa}, and for rows stored before the column
 */
public record Observation(
        String source,
        String grade,
        String recordId,
        List<String> aliases,
        String packageKey,
        Map<String, Object> affected,
        boolean exploited,
        Instant asOf,
        String artefactSha256,
        String historyRef,
        List<String> upstream,
        String ecosystem) {

    public static final String OBSERVED = "observed";
    public static final String RECONSTRUCTED = "reconstructed";

    /** The ledger sources, as the table's {@code ledger_observations_source_known} check lists them. */
    public static final Set<String> SOURCES = Set.of("cisa-kev", "enisa-kev", "osv", "ghsa", "euvd", "nvd");

    private static final int MAX_HISTORY_REF = 300;
    private static final int MAX_ECOSYSTEM = 200;
    /** The sources whose rows can have upstream IDs and an ecosystem: those read from OSV records. */
    private static final Set<String> OSV_SOURCES = Set.of("osv", "ghsa");

    public Observation {
        if (source == null || !SOURCES.contains(source)) {
            throw new IllegalArgumentException("source must be one of cisa-kev, enisa-kev, osv, ghsa, euvd, nvd");
        }
        if (!OBSERVED.equals(grade) && !RECONSTRUCTED.equals(grade)) {
            throw new IllegalArgumentException("grade must be observed or reconstructed");
        }
        if (recordId == null || !Identifiers.OSV_ID.matcher(recordId).matches()) {
            throw new IllegalArgumentException("record ID must match [A-Za-z][A-Za-z0-9._:-]{1,127}");
        }
        Objects.requireNonNull(aliases, "aliases");
        TreeSet<String> sorted = new TreeSet<>();
        for (String alias : aliases) {
            if (alias == null || !Identifiers.OSV_ID.matcher(alias).matches()) {
                throw new IllegalArgumentException("aliases must match [A-Za-z][A-Za-z0-9._:-]{1,127}");
            }
            sorted.add(alias);
        }
        sorted.add(recordId);
        aliases = List.copyOf(sorted);
        if (packageKey != null && (packageKey.isEmpty() || !PackageKey.storable(packageKey))) {
            throw new IllegalArgumentException(
                    "package key must be null or text without NUL or lone surrogates, not empty");
        }
        if (affected != null) {
            affected = canonicalCopy(affected);
        }
        asOf = Objects.requireNonNull(asOf, "asOf").truncatedTo(ChronoUnit.MILLIS);
        if (!Sha256.isHex(artefactSha256)) {
            throw new IllegalArgumentException("artefact SHA-256 must be 64 lowercase hex characters");
        }
        if (historyRef != null && (historyRef.isEmpty() || historyRef.length() > MAX_HISTORY_REF
                || !PackageKey.storable(historyRef))) {
            throw new IllegalArgumentException(
                    "history ref must be null or 1 to 300 characters without NUL or lone surrogates");
        }
        Objects.requireNonNull(upstream, "upstream");
        if (!upstreamOf(upstream).equals(upstream)) {
            throw new IllegalArgumentException("upstream must hold CVE and GHSA IDs that match "
                    + "[A-Za-z][A-Za-z0-9._:-]{1,127}, each once");
        }
        if (!upstream.isEmpty() && !OSV_SOURCES.contains(source)) {
            throw new IllegalArgumentException("upstream must be empty for a source other than osv and ghsa");
        }
        upstream = List.copyOf(upstream);
        if (ecosystem != null && !ecosystem.equals(ecosystemOf(ecosystem))) {
            throw new IllegalArgumentException(
                    "ecosystem must be null or 1 to 200 characters without NUL or lone surrogates");
        }
        if (ecosystem != null && !OSV_SOURCES.contains(source)) {
            throw new IllegalArgumentException("ecosystem must be null for a source other than osv and ghsa");
        }
    }

    /** A row without an ecosystem: every source but OSV's, and a row stored before the column. */
    public Observation(String source, String grade, String recordId, List<String> aliases, String packageKey,
                       Map<String, Object> affected, boolean exploited, Instant asOf, String artefactSha256,
                       String historyRef, List<String> upstream) {
        this(source, grade, recordId, aliases, packageKey, affected, exploited, asOf, artefactSha256, historyRef,
                upstream, null);
    }

    /** A row without upstream IDs or an ecosystem: every source but OSV's. */
    public Observation(String source, String grade, String recordId, List<String> aliases, String packageKey,
                       Map<String, Object> affected, boolean exploited, Instant asOf, String artefactSha256,
                       String historyRef) {
        this(source, grade, recordId, aliases, packageKey, affected, exploited, asOf, artefactSha256, historyRef,
                List.of(), null);
    }

    /**
     * What a row keeps of an OSV entry's {@code package.ecosystem}: the text itself when it is 1 to 200 characters
     * without NUL or a lone surrogate, which PostgreSQL cannot store, otherwise null. The OSV ecosystems seen so far
     * are under 40 characters.
     */
    public static String ecosystemOf(String ecosystem) {
        return ecosystem != null && !ecosystem.isEmpty() && ecosystem.length() <= MAX_ECOSYSTEM
                && PackageKey.storable(ecosystem) ? ecosystem : null;
    }

    /**
     * What a row keeps of an OSV record's {@code upstream}: the IDs witnyx-core keeps (CVE and GitHub advisory
     * IDs, each once, in order) that are also identifiers ({@link Identifiers#OSV_ID}), so the table can hold them.
     * Null elements are dropped.
     */
    public static List<String> upstreamOf(Collection<String> ids) {
        List<String> identifiers = new ArrayList<>(ids.size());
        for (String id : ids) {
            if (id != null && Identifiers.OSV_ID.matcher(id).matches()) {
                identifiers.add(id);
            }
        }
        return new OsvVulnerability(null, List.of(), identifiers, null, List.of(), List.of()).upstream();
    }

    /**
     * The IDs that name this record's flaw, sorted: {@link #identifiers(String, Collection, List)} of this row.
     * Known-when groups ranged rows on them, and the other sources join through them.
     */
    public List<String> identifiers() {
        return identifiers(recordId, aliases, upstream);
    }

    /**
     * The IDs that name a record's flaw, sorted, by witnyx-core's rule ({@code OsvVulnerability.ids()}): the record
     * ID, its aliases, and its upstream IDs when they name one flaw (one CVE at most and one GitHub advisory at
     * most). The upstream IDs of an advisory that fixes several flaws are left out: they would join unrelated flaws.
     *
     * @param aliases  the row's aliases, as stored
     * @param upstream the row's upstream IDs, as stored
     */
    public static List<String> identifiers(String recordId, Collection<String> aliases, List<String> upstream) {
        return List.copyOf(new TreeSet<>(rule(recordId, aliases, upstream).ids()));
    }

    /**
     * The CVEs to look up only on the exploited lists, sorted: those of an advisory that fixes several flaws, which
     * witnyx-core's {@code OsvVulnerability.allCveIds()} names and {@link #identifiers()} does not. Empty for
     * every other row.
     */
    public List<String> exploitedLookups() {
        OsvVulnerability rule = rule(recordId, aliases, upstream);
        Set<String> lookups = new TreeSet<>(rule.allCveIds());
        lookups.removeAll(rule.ids());
        return List.copyOf(lookups);
    }

    private static OsvVulnerability rule(String recordId, Collection<String> aliases, List<String> upstream) {
        return new OsvVulnerability(recordId, List.copyOf(aliases), upstream, null, List.of(), List.of());
    }

    /**
     * The SHA-256 of the canonical JSON of {@code {aliases, packageKey, affected, exploited}}, with
     * {@code upstream} too when it is not empty and {@code ecosystem} when it is not null: what was said, not who
     * said it, when or where. With source, grade, record ID and package key, it is the dedupe key (ruling 25). A row
     * without either keeps the hash it had before the two columns existed, so it is not stored again. Two entries of
     * one record that differ only in their ecosystem are two rows (issue #16).
     */
    public String contentSha256() {
        Map<String, Object> content = new LinkedHashMap<>();
        content.put("aliases", aliases);
        content.put("packageKey", packageKey);
        content.put("affected", affected);
        content.put("exploited", exploited);
        if (!upstream.isEmpty()) {
            content.put("upstream", upstream);
        }
        if (ecosystem != null) {
            content.put("ecosystem", ecosystem);
        }
        return Sha256.hex(CanonicalJson.canonicalBytes(content));
    }

    /** Checks the value model by writing canonical JSON, then reads it back as an unmodifiable tree. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> canonicalCopy(Map<String, Object> affected) {
        Object tree;
        try {
            tree = CanonicalJson.parse(CanonicalJson.canonicalize(affected));
        } catch (IllegalArgumentException e) {
            throw badAffected();
        }
        return (Map<String, Object>) freeze(tree);
    }

    private static Object freeze(Object value) {
        if (value instanceof String text) {
            if (text.indexOf(0) >= 0) {
                throw badAffected();
            }
            return text;
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                copy.put((String) freeze(entry.getKey()), freeze(entry.getValue()));
            }
            return Collections.unmodifiableMap(copy);
        }
        if (value instanceof List<?> list) {
            List<Object> copy = new ArrayList<>(list.size());
            for (Object item : list) {
                copy.add(freeze(item));
            }
            return Collections.unmodifiableList(copy);
        }
        return value;
    }

    private static IllegalArgumentException badAffected() {
        return new IllegalArgumentException("affected must be canonical JSON without NUL characters");
    }
}
