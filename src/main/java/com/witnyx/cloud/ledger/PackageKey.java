package com.witnyx.cloud.ledger;

import com.witnyx.core.sbom.Purl;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * The package an observation is about, {@code <purl type>:<OSV package name>} (ruling 28), such as
 * {@code maven:org.apache.logging.log4j:log4j-core}, {@code npm:@angular/core} or {@code pypi:django}. A customer's
 * {@code purl@version} and an OSV {@code affected} entry meet on this key; the version is matched separately, by
 * {@link AffectedMatcher}.
 * <p>
 * The OSV name copies the core's package-private {@code OsvVulnerability.osvName}, and the ecosystem table copies the
 * core's {@code OsvEcosystems}, so that the ledger and the CLI agree on which package an OSV entry names
 * ({@code PackageKeyTest} pins it against the core's public {@code OsvVulnerability.fixedVersionFor}). Two places
 * are deliberately stricter than the core, which matches more loosely when it looks for a fix: names are compared
 * exactly (the core ignores case when an entry has no usable {@code purl}), and an ecosystem the table lacks, such as
 * {@code Debian:12}, gives no key (the core accepts any such entry whose name matches).
 */
public final class PackageKey {

    /**
     * The longest key, in UTF-8 bytes: the longest production purl the ingest keeps. A longer key could not go into
     * the B-tree indexes on {@code ledger_observations}, and its insert would stop the build at that entry.
     */
    public static final int MAX_BYTES = 2048;

    /** Copied from the core's {@code OsvEcosystems}: OSV ecosystem names, lower-cased, and the purl type of each. */
    private static final Map<String, String> PURL_TYPE_BY_ECOSYSTEM = Map.ofEntries(
            Map.entry("maven", "maven"),
            Map.entry("npm", "npm"),
            Map.entry("pypi", "pypi"),
            Map.entry("go", "golang"),
            Map.entry("nuget", "nuget"),
            Map.entry("crates.io", "cargo"),
            Map.entry("rubygems", "gem"),
            Map.entry("packagist", "composer"),
            Map.entry("pub", "pub"),
            Map.entry("hex", "hex"),
            Map.entry("swifturl", "swift"),
            Map.entry("cran", "cran"));

    private PackageKey() {
    }

    /**
     * The key of a package URL; its version, qualifiers and subpath are ignored.
     *
     * @return empty only when the key could not be stored: it would hold a NUL character or a lone surrogate, or be
     *         longer than {@link #MAX_BYTES} UTF-8 bytes
     */
    public static Optional<String> of(Purl purl) {
        Objects.requireNonNull(purl, "purl");
        return key(purl.type(), osvName(purl));
    }

    /**
     * The key of an OSV {@code affected[].package}: from its {@code purl} when that parses as a package URL, as the
     * core decides it, otherwise from the ecosystem and the name. The ecosystem's base name (before any {@code :},
     * trimmed and lower-cased) gives the purl type; a PyPI name is lower-cased with {@code _} made {@code -}, as
     * {@link Purl} normalises it.
     *
     * @param ecosystem the entry's {@code ecosystem}, or null
     * @param name      the entry's {@code name}, or null
     * @param purl      the entry's {@code purl}, or null
     * @return empty when neither way gives a key (an ecosystem the table lacks, no name), or the key could not be
     *         stored, as for {@link #of}
     */
    public static Optional<String> ofOsv(String ecosystem, String name, String purl) {
        if (purl != null) {
            Optional<Purl> parsed = Purl.tryParse(purl);
            if (parsed.isPresent()) {
                return of(parsed.get());
            }
        }
        if (ecosystem == null || name == null) {
            return Optional.empty();
        }
        String type = PURL_TYPE_BY_ECOSYSTEM.get(ecosystem.split(":", 2)[0].trim().toLowerCase(Locale.ROOT));
        if (type == null) {
            return Optional.empty();
        }
        return key(type, "pypi".equals(type) ? name.toLowerCase(Locale.ROOT).replace('_', '-') : name);
    }

    /** How OSV names a package in {@code affected[].package.name}: the core's {@code OsvVulnerability.osvName}. */
    static String osvName(Purl purl) {
        if (purl.namespace() == null) {
            return purl.name();
        }
        return switch (purl.type()) {
            case "maven" -> purl.namespace() + ":" + purl.name();
            case "npm", "golang", "composer" -> purl.namespace() + "/" + purl.name();
            default -> purl.name();
        };
    }

    private static Optional<String> key(String type, String name) {
        if (name.isEmpty()) {
            return Optional.empty();
        }
        String key = type + ":" + name;
        if (!storable(key) || key.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            return Optional.empty();
        }
        return Optional.of(key);
    }

    /** PostgreSQL text holds no NUL character, and canonical JSON no lone surrogate. */
    public static boolean storable(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == 0) {
                return false;
            }
            if (Character.isHighSurrogate(c) && i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(c)) {
                return false;
            }
        }
        return true;
    }
}
