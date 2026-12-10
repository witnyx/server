package com.witnyx.cloud.feeds;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * The patterns that feed and customer data must match before it fills a path segment or a query value (ruling 14).
 * Each pattern is matched against the whole value with {@link java.util.regex.Matcher#matches()}, so nothing can
 * follow or precede an identifier.
 */
public final class Identifiers {

    /** A CVE ID: {@code CVE-2021-44228}. The sequence number has 4 or more digits (CVE ID syntax since 2014). */
    public static final Pattern CVE = Pattern.compile("CVE-[0-9]{4}-[0-9]{4,19}");

    /** A GitHub advisory ID: {@code GHSA-jfh8-c2jp-5v3q}, three groups of four from GitHub's own alphabet. */
    public static final Pattern GHSA = Pattern.compile("GHSA(-[23456789cfghjmpqrvwx]{4}){3}");

    /** An EUVD ID: {@code EUVD-2021-34768}. */
    public static final Pattern EUVD = Pattern.compile("EUVD-[0-9]{4}-[0-9]{1,19}");

    /** An OSV record ID, such as {@code GHSA-...}, {@code PYSEC-2021-19} or {@code GO-2022-0001}. */
    public static final Pattern OSV_ID = Pattern.compile("[A-Za-z][A-Za-z0-9._:-]{1,127}");

    /** A full git commit ID (SHA-1), lowercase. */
    public static final Pattern GIT_COMMIT = Pattern.compile("[0-9a-f]{40}");

    /**
     * An advisory file in {@code github/advisory-database}, such as
     * {@code advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json}: the directory and
     * the file name hold the same GHSA ID.
     */
    public static final Pattern ADVISORY_PATH = Pattern.compile(
            "advisories/(github-reviewed|unreviewed)/[0-9]{4}/[0-9]{2}/"
                    + "(?<id>GHSA(-[23456789cfghjmpqrvwx]{4}){3})/\\k<id>\\.json");

    /** A GitHub repository, {@code owner/name}: {@code cisagov/kev-data}. */
    public static final Pattern REPOSITORY = Pattern.compile("[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}");

    /** An RFC 3339 instant in UTC, with 0 to 9 fraction digits: {@code 2025-01-27T22:38:50Z}. */
    public static final Pattern TIMESTAMP =
            Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z");

    private Identifiers() {
    }

    /**
     * Returns {@code value} when the whole of it matches {@code pattern}.
     *
     * @param what names the value in the message, for example {@code "CVE ID"}; written in code
     * @throws IllegalArgumentException for {@code null} or a value that does not match; the message names
     *                                  {@code what}, never the value, which is outside text
     */
    public static String require(Pattern pattern, String value, String what) {
        Objects.requireNonNull(pattern, "pattern");
        Objects.requireNonNull(what, "what");
        if (value == null || !pattern.matcher(value).matches()) {
            throw new IllegalArgumentException("not a valid " + what);
        }
        return value;
    }
}
