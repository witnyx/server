package com.witnyx.cloud.ingest;

/**
 * The bounds on one package URL taken from customer text outside an SBOM: the length of a stored text
 * ({@link SbomIntake#MAX_TEXT}) and the slashes after a leading {@code pkg:} ({@link SbomValueCount#MAX_PURL_SLASHES}),
 * counted by the SBOM pass's own {@code PurlStart}, so the two never differ (scan F9). The core's package URL parser
 * strips those slashes one at a time, copying the rest of the value each time, so a value with a million of them
 * costs quadratic time. It is public because the radar, which reads a stored report's package URLs, calls it.
 */
public final class PurlBounds {

    /** The most characters of one package URL. */
    public static final int MAX_LENGTH = SbomIntake.MAX_TEXT;
    /** The most slashes after {@code pkg:} at the start of a package URL. */
    public static final int MAX_SLASHES = SbomValueCount.MAX_PURL_SLASHES;

    private static final int CHUNK = 256;

    private PurlBounds() {
    }

    /** True for an absent value, or one within both bounds. */
    public static boolean within(String purl) {
        return !tooLong(purl) && !tooManySlashes(purl);
    }

    /** True when the value is longer than {@link #MAX_LENGTH} characters. */
    public static boolean tooLong(String purl) {
        return purl != null && purl.length() > MAX_LENGTH;
    }

    /** True when more than {@link #MAX_SLASHES} slashes follow a leading {@code pkg:}. */
    public static boolean tooManySlashes(String purl) {
        if (purl == null) {
            return false;
        }
        SbomValueCount.PurlStart start = new SbomValueCount.PurlStart();
        char[] chunk = new char[CHUNK];
        for (int from = 0; from < purl.length(); from += CHUNK) {
            int to = Math.min(purl.length(), from + CHUNK);
            purl.getChars(from, to, chunk, 0);
            if (!start.feed(chunk, 0, to - from)) {
                return true;
            }
        }
        return false;
    }
}
