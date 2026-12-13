package com.witnyx.cloud.ingest;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomFormat;
import com.witnyx.core.sbom.SbomLoader;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.StringJoiner;
import java.util.function.BiFunction;
import java.util.regex.Pattern;

/**
 * Reads an uploaded SBOM with the core's hardened parsers (spec sections 5 and 8): CycloneDX JSON or XML, or SPDX
 * 2.2 or 2.3 JSON. The core's exception messages can quote the SBOM, so only its {@link ErrorCode} is used, and the
 * {@link IngestException} carries no cause.
 * <p>
 * SBOM text is customer text. Names and versions go into {@code deploy_components}, never into evidence, cut to
 * 2,048 characters; the spec version goes into evidence, so it is kept only when it is version-shaped (digits and
 * dots, as {@code 1.6} or {@code 2.3}: the core gives SPDX's without its {@code SPDX-}) and is null otherwise
 * (ruling 11, spec 6.4). Before the cut, U+0000 (which
 * PostgreSQL text refuses) and lone surrogates (which evidence's canonical JSON refuses, and UTF-8 cannot hold)
 * become U+FFFD, so a well-formed SBOM never fails at the database. A cut never splits a surrogate pair.
 * <p>
 * Before the core reads it, {@link SbomValueCount} counts the SBOM's values in one streaming pass, and an SBOM over
 * {@link #MAX_JSON_TOKENS} or {@link #MAX_XML_VALUES} is refused with {@code 413 too_large} (plan C5B1, ruling W15):
 * the core builds a tree of the whole document, and the caps keep one upload within the heap that the service sets
 * aside for it. The refusal is a {@link SbomRefusal}, which names the bound that the SBOM met so that
 * {@link DeployController} can log it; the answer is the same for every bound (plan C5B2, ruling 14).
 */
public final class SbomIntake {

    /** The most characters kept of a component's name or version. */
    public static final int MAX_TEXT = 2048;
    /**
     * The most tokens a JSON SBOM may hold, names and closing brackets included (plan C5B1, ruling W15). The densest
     * upload at the caps, a component for every token and a report of short strings at its own cap, needed under 600
     * MiB of heap. Components with a type, a bom-ref, a name, a version and a package URL take 12 tokens each, so
     * about 125,000 of them fit.
     */
    public static final long MAX_JSON_TOKENS = 1_500_000;
    /**
     * The most start elements, attributes and pieces of text an XML SBOM may hold (plan C5B1, ruling W15). The densest
     * upload at the caps, an empty component element for every value, needed under 700 MiB of heap. Components with
     * the same five facts take 9 values each, so about 166,000 of them fit.
     */
    public static final long MAX_XML_VALUES = 1_500_000;
    /** What a spec version must look like to be recorded: two or three numbers of one to three digits. */
    private static final Pattern SPEC_VERSION = Pattern.compile("[0-9]{1,3}\\.[0-9]{1,3}(\\.[0-9]{1,3})?");

    private static final Logger LOG = LoggerFactory.getLogger(SbomIntake.class);
    private static final int REPLACEMENT = 0xFFFD;
    private static final int SCHEME_LENGTH = "pkg:".length();

    private SbomIntake() {
    }

    /**
     * Parses the SBOM and lists its components in SBOM order.
     *
     * @throws IngestException {@link IngestError#TOO_LARGE} with the SBOM's own message for an SBOM over its value
     *                         cap, before the core reads it: a {@link SbomRefusal} that names the bound;
     *                         {@link IngestError#SBOM_UNSUPPORTED} and {@link IngestError#SBOM_EMPTY} for the
     *                         core's {@code WX-SBOM-UNSUPPORTED} and {@code WX-SBOM-EMPTY};
     *                         {@link IngestError#SBOM_NOT_PARSED} for every other failure, an input that is empty
     *                         or white space only included
     */
    public static ParsedSbom read(byte[] sbom) {
        return read(sbom, (bytes, source) -> new SbomLoader().load(bytes, source));
    }

    /** {@link #read(byte[])} with the loader given, so a test can force an unexpected failure. */
    static ParsedSbom read(byte[] sbom, BiFunction<byte[], String, Sbom> loader) {
        Objects.requireNonNull(sbom, "sbom");
        SbomValueCount.Over over = SbomValueCount.check(sbom, MAX_JSON_TOKENS, MAX_XML_VALUES);
        if (over != null) {
            throw new SbomRefusal(over);
        }
        Sbom parsed;
        try {
            parsed = loader.apply(sbom, "upload");
        } catch (WitnyxException e) {
            throw new IngestException(error(e.code()));
        } catch (RuntimeException e) {
            // A defect here is answered as the customer's SBOM; the class alone tells the operator. Never the
            // message or cause, which can quote the SBOM.
            LOG.warn("ingest: the SBOM reader failed with {}; answered sbom_not_parsed", e.getClass().getName());
            throw new IngestException(IngestError.SBOM_NOT_PARSED);
        }
        List<ParsedSbom.ComponentRow> rows = new ArrayList<>(parsed.components().size());
        int withPurl = 0;
        for (Component component : parsed.components()) {
            String purl = component.hasVersionedPurl()
                    ? storablePurl(component.purl(), component.qualifiers()) : null;
            if (purl != null) {
                withPurl++;
            }
            rows.add(new ParsedSbom.ComponentRow(rows.size(), purl,
                    text(component.name(), MAX_TEXT), text(component.version(), MAX_TEXT)));
        }
        return new ParsedSbom(Sha256.hex(sbom), format(parsed.format()),
                specVersion(parsed.specVersion()), rows.size(), withPurl, rows);
    }

    /** The spec version when it is version-shaped, else null: it goes into permanent evidence. */
    private static String specVersion(String value) {
        return value != null && SPEC_VERSION.matcher(value).matches() ? value : null;
    }

    /** The upload error for the core's code; anything but the two named codes means the SBOM was not parsed. */
    static IngestError error(ErrorCode code) {
        return switch (code) {
            case SBOM_UNSUPPORTED -> IngestError.SBOM_UNSUPPORTED;
            case SBOM_EMPTY -> IngestError.SBOM_EMPTY;
            case null, default -> IngestError.SBOM_NOT_PARSED;
        };
    }

    private static String format(SbomFormat format) {
        return switch (format) {
            case CYCLONEDX -> "cyclonedx";
            case SPDX -> "spdx";
        };
    }

    /**
     * The package URL to keep, or null; see {@link #storable(String)}. It is the canonical form, which leaves out
     * the qualifiers, with two of them after it, in key order as the purl spec's canonical form sorts them:
     * <ul>
     *   <li>{@code distro}, percent-encoded as the core encodes a package URL. It names the distribution release a
     *       Linux package was built for ({@code debian-12}, {@code rhel-8.7}), so known-when reads only the OSV
     *       entries for it (issue #16). When it would make the package URL too long to keep, it is left out and
     *       the package URL kept without it.</li>
     *   <li>{@code epoch}, when it changes the version that rpm or dpkg compares ({@link PurlQualifiers#fullVersion}):
     *       an rpm or deb version without an epoch of its own, and an epoch other than 0. Syft writes an RPM's epoch
     *       only as that qualifier, and OSV's ranges carry it in their versions, so known-when needs it (issue #10).
     *       It is part of the version: a package URL too long to keep with it is not kept.</li>
     * </ul>
     * No other qualifier is kept.
     */
    static String storablePurl(Purl purl, PurlQualifiers qualifiers) {
        if (canonicalLengthAtLeast(purl) > MAX_TEXT) {
            return null;
        }
        String canonical = purl.canonical();
        String epoch = Objects.equals(qualifiers.fullVersion(purl), purl.version())
                ? null : "epoch=" + qualifiers.epoch();
        if (qualifiers.distro() != null) {
            String withDistro = storable(withQualifiers(canonical, "distro=" + encode(qualifiers.distro()), epoch));
            if (withDistro != null) {
                return withDistro;
            }
        }
        return storable(withQualifiers(canonical, epoch));
    }

    /** The package URL with the qualifiers that are not null, joined by {@code &} after a {@code ?}. */
    private static String withQualifiers(String canonical, String... qualifiers) {
        StringJoiner joined = new StringJoiner("&", "?", "").setEmptyValue("");
        for (String qualifier : qualifiers) {
            if (qualifier != null) {
                joined.add(qualifier);
            }
        }
        return canonical + joined;
    }

    /** Percent-encodes as the core's {@code Purl} does, which {@link PurlQualifiers#parse} decodes. */
    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20").replace("%3A", ":")
                .replace("%7E", "~");
    }

    /**
     * A length the canonical form is never shorter than: {@code pkg:}, the type, a slash, the namespace's characters
     * but its slashes (the core drops a trailing empty segment), the name, and an {@code @} and the version. Encoding
     * only lengthens. Above {@link #MAX_TEXT} the form is never built (plan C5B1, ruling R3): the core splits the
     * namespace on every slash to build it.
     */
    static long canonicalLengthAtLeast(Purl purl) {
        long length = SCHEME_LENGTH + purl.type().length() + 1 + purl.name().length();
        String namespace = purl.namespace();
        if (namespace != null) {
            length += namespace.length() - namespace.chars().filter(c -> c == '/').count();
        }
        if (purl.version() != null) {
            length += 1 + purl.version().length();
        }
        return length;
    }

    /**
     * The canonical package URL, or null when it cannot be kept whole. The core percent-encodes the namespace, name
     * and version but not the type, so a hostile type could hold any character. A package URL is never cut, since
     * a cut one would name another version: one that is not printable ASCII or is longer than 2,048 characters
     * counts as no package URL.
     */
    private static String storable(String canonical) {
        if (canonical.length() > MAX_TEXT) {
            return null;
        }
        for (int i = 0; i < canonical.length(); i++) {
            char c = canonical.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return null;
            }
        }
        return canonical;
    }

    /**
     * {@code value} with U+0000 and lone surrogates replaced by U+FFFD, cut to at most {@code max} UTF-16 code
     * units, never inside a surrogate pair; null stays null.
     */
    static String text(String value, int max) {
        if (value == null) {
            return null;
        }
        StringBuilder out = new StringBuilder(Math.min(value.length(), max));
        int i = 0;
        while (i < value.length()) {
            int codePoint = value.codePointAt(i);
            i += Character.charCount(codePoint);
            if (codePoint == 0 || Character.getType(codePoint) == Character.SURROGATE) {
                codePoint = REPLACEMENT;
            }
            if (out.length() + Character.charCount(codePoint) > max) {
                break;
            }
            out.appendCodePoint(codePoint);
        }
        return out.toString();
    }
}
