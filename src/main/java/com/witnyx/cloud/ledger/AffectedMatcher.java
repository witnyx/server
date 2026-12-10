package com.witnyx.cloud.ledger;

import com.witnyx.core.sbom.VersionComparator;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Whether an OSV {@code affected} entry, as {@link Observation#affected()} stores it, includes one version of its
 * package (ruling 26). Matching is local, so a version is judged the same way for every source that gives ranges,
 * and C3's radar uses the same class.
 * <p>
 * The evaluation is the one the OSV schema documents (version 1.9.2, "Evaluation",
 * https://ossf.github.io/osv-schema/#evaluation), with the core's order for the package's ecosystem as the ordering
 * ({@link VersionComparator#forPurlType} of the package key's purl type): dpkg's order for a Debian or Ubuntu package
 * ({@code deb:} key), so that {@code 1.2.3-1} is below its security update {@code 1.2.3-1+deb12u1}, and the core's
 * general {@link VersionComparator#INSTANCE} for every other key and for an unknown one:
 * <ul>
 *   <li>the version is affected when {@code versions} holds it exactly (string equality), or when one range
 *       includes it;</li>
 *   <li>a range counts only when the version is before its limits: below at least one {@code limit} event, or any
 *       version when the range has none. A limit containing {@code *} is infinity;</li>
 *   <li>the range's events are sorted by version, an {@code introduced} of {@code "0"} lowest of all, and walked in
 *       that order: the version becomes affected at an {@code introduced} it is at or above, and unaffected at a
 *       {@code fixed} it is at or above or a {@code last_affected} it is above. The state after the last event is the
 *       range's answer.</li>
 * </ul>
 * Only {@code ECOSYSTEM} and {@code SEMVER} ranges are evaluated; {@code GIT} ranges name commits, not versions, and
 * never match, nor does any other type. A shape that does not follow the schema never throws: a {@code versions}
 * that is not a list holds no version, and a range does not match unless it is an object with a type and a list of
 * events, each an object with exactly one of {@code introduced}, {@code fixed}, {@code last_affected} and
 * {@code limit}, whose value is a string. A range whose versions have no consistent order does not match either.
 */
public final class AffectedMatcher {

    private static final Set<String> EVALUATED = Set.of("ECOSYSTEM", "SEMVER");

    private enum Kind { INTRODUCED, FIXED, LAST_AFFECTED, LIMIT }

    /** One event of a range: its kind and its version. */
    private record Event(Kind kind, String version) {

        /** {@code introduced: "0"}, which the schema places before every version. */
        boolean beginning() {
            return kind == Kind.INTRODUCED && "0".equals(version);
        }
    }

    /** By version, the beginning first; equal versions keep their order, as the sort is stable. */
    private static Comparator<Event> byVersion(Comparator<String> order) {
        return (a, b) -> {
            if (a.beginning() || b.beginning()) {
                return Boolean.compare(!a.beginning(), !b.beginning());
            }
            return order.compare(a.version(), b.version());
        };
    }

    private AffectedMatcher() {
    }

    /**
     * True when {@code affected} includes {@code version}, for the package {@code packageKey} (see {@link PackageKey}).
     * The key tells the matcher the ecosystem. Its purl type chooses the version order: dpkg's for {@code deb:}, the
     * core's general order otherwise. For a Go package ({@code golang:} key) and for {@code SEMVER} ranges a
     * {@code +...} build suffix is dropped from the versions before they are compared, so {@code 20.10.0+incompatible}
     * is {@code 20.10.0}. In other ecosystems {@code +} is part of the version ({@code 1.2.3-1+deb12u1}) and stays.
     *
     * @param affected   {@code {"versions": [..], "ranges": [{"type", "events": [..]}]}}, or null (no match)
     * @param packageKey the key of the package the entry is about, as stored with the observation; null only when
     *                   not known, and then the general order is used and a Go version is not recognised as one
     * @throws NullPointerException for a null version
     */
    public static boolean affects(Map<String, Object> affected, String version, String packageKey) {
        Objects.requireNonNull(version, "version");
        if (affected == null) {
            return false;
        }
        boolean go = packageKey != null && packageKey.startsWith("golang:");
        Comparator<String> order = order(packageKey);
        if (affected.get("versions") instanceof List<?> versions && listed(versions, version, go, order)) {
            return true;
        }
        if (!(affected.get("ranges") instanceof List<?> ranges)) {
            return false;
        }
        for (Object range : ranges) {
            if (range instanceof Map<?, ?> map && includes(map, version, go, order)) {
                return true;
            }
        }
        return false;
    }

    /** The core's version order for the purl type before the key's first {@code :}; the general one for no key. */
    private static Comparator<String> order(String packageKey) {
        int colon = packageKey == null ? -1 : packageKey.indexOf(':');
        return colon < 0 ? VersionComparator.INSTANCE : VersionComparator.forPurlType(packageKey.substring(0, colon));
    }

    /** The exact string, or an entry the comparator calls equal (a leading {@code v}, trailing zeros); never throws. */
    private static boolean listed(List<?> versions, String version, boolean go, Comparator<String> order) {
        if (versions.contains(version)) {
            return true;
        }
        String wanted = go ? withoutBuild(version) : version;
        for (Object entry : versions) {
            if (!(entry instanceof String text)) {
                continue;
            }
            try {
                if (order.compare(go ? withoutBuild(text) : text, wanted) == 0) {
                    return true;
                }
            } catch (RuntimeException e) {
                // the comparator cannot read this entry: it does not match
            }
        }
        return false;
    }

    /** The version without a {@code +...} build suffix. */
    private static String withoutBuild(String version) {
        int plus = version.indexOf('+');
        return plus > 0 ? version.substring(0, plus) : version;
    }

    private static boolean includes(Map<?, ?> range, String testVersion, boolean go, Comparator<String> order) {
        if (!(range.get("type") instanceof String type) || !EVALUATED.contains(type)
                || !(range.get("events") instanceof List<?> raw)) {
            return false;
        }
        boolean strip = go || "SEMVER".equals(type);
        String version = strip ? withoutBuild(testVersion) : testVersion;
        List<Event> events = new ArrayList<>(raw.size());
        for (Object item : raw) {
            Event event = event(item);
            if (event == null) {
                return false;
            }
            events.add(strip ? new Event(event.kind(), withoutBuild(event.version())) : event);
        }
        if (!beforeLimits(events, version, order)) {
            return false;
        }
        List<Event> ordered = new ArrayList<>(events.size());
        for (Event event : events) {
            if (event.kind() != Kind.LIMIT) {
                ordered.add(event);
            }
        }
        try {
            ordered.sort(byVersion(order));
        } catch (IllegalArgumentException e) {
            // the versions have no consistent order: the range cannot be evaluated
            return false;
        }
        boolean vulnerable = false;
        for (Event event : ordered) {
            switch (event.kind()) {
                case INTRODUCED -> {
                    if (event.beginning() || order.compare(version, event.version()) >= 0) {
                        vulnerable = true;
                    }
                }
                case FIXED -> {
                    if (order.compare(version, event.version()) >= 0) {
                        vulnerable = false;
                    }
                }
                case LAST_AFFECTED -> {
                    if (order.compare(version, event.version()) > 0) {
                        vulnerable = false;
                    }
                }
                case LIMIT -> {
                    // limits were applied before the walk
                }
            }
        }
        return vulnerable;
    }

    /** Below at least one limit, or no limit at all (an implicit {@code *}). */
    private static boolean beforeLimits(List<Event> events, String version, Comparator<String> order) {
        boolean limited = false;
        for (Event event : events) {
            if (event.kind() == Kind.LIMIT) {
                limited = true;
                if (event.version().contains("*") || order.compare(version, event.version()) < 0) {
                    return true;
                }
            }
        }
        return !limited;
    }

    /** The event, or null when it is not an object with exactly one known member whose value is a string. */
    private static Event event(Object item) {
        if (!(item instanceof Map<?, ?> map)) {
            return null;
        }
        Event found = null;
        for (Kind kind : Kind.values()) {
            String name = kind.name().toLowerCase(Locale.ROOT);
            if (!map.containsKey(name)) {
                continue;
            }
            if (found != null || !(map.get(name) instanceof String value)) {
                return null;
            }
            found = new Event(kind, value);
        }
        return found;
    }
}
