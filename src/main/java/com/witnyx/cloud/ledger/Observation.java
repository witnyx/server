package com.witnyx.cloud.ledger;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.json.CanonicalJson;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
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
        String historyRef) {

    public static final String OBSERVED = "observed";
    public static final String RECONSTRUCTED = "reconstructed";

    /** The ledger sources, as the table's {@code ledger_observations_source_known} check lists them. */
    public static final Set<String> SOURCES = Set.of("cisa-kev", "enisa-kev", "osv", "ghsa", "euvd", "nvd");

    private static final int MAX_HISTORY_REF = 300;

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
    }

    /**
     * The SHA-256 of the canonical JSON of {@code {aliases, packageKey, affected, exploited}}: what was said, not
     * who said it, when or where. With source, grade, record ID and package key, it is the dedupe key (ruling 25).
     */
    public String contentSha256() {
        Map<String, Object> content = new LinkedHashMap<>();
        content.put("aliases", aliases);
        content.put("packageKey", packageKey);
        content.put("affected", affected);
        content.put("exploited", exploited);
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
