package com.witnyx.cloud.feeds;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Builds feed URLs from a configured base (ruling 14). Data fills only path segments and query values, which are
 * percent-encoded here; the scheme, host and port are always the base's, and a result whose scheme, host or port
 * differs is refused. Callers match data against an {@link Identifiers} pattern first.
 * <p>
 * Encoding keeps only the RFC 3986 unreserved characters ({@code A-Z a-z 0-9 - . _ ~}); every other character,
 * {@code /} included, becomes {@code %XX} of its UTF-8 bytes, with uppercase hex. Messages are fixed text and never
 * quote a segment, a query value or the base.
 */
public final class FeedUrls {

    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    private FeedUrls() {
    }

    /**
     * Appends {@code segments} to the base's path, each percent-encoded, and adds {@code query} in its iteration
     * order (pass a {@link java.util.LinkedHashMap} for more than one parameter). A trailing {@code /} on the base
     * path is dropped first, so {@code https://api.osv.dev} and {@code https://api.osv.dev/} give the same result.
     *
     * @throws IllegalArgumentException for a base that is not an absolute URL with a host, or has user info, a
     *                                  query or a fragment; for an empty, {@code .} or {@code ..} segment; for an
     *                                  empty query name; for a {@code null} or a lone surrogate anywhere; or for a
     *                                  result whose scheme, host or port differs from the base
     */
    public static URI resolve(URI base, List<String> segments, Map<String, String> query) {
        Objects.requireNonNull(segments, "segments");
        Objects.requireNonNull(query, "query");
        checkBase(base);
        StringBuilder url = start(base);
        for (String segment : segments) {
            appendSegment(url, segment);
        }
        String separator = "?";
        for (Map.Entry<String, String> parameter : query.entrySet()) {
            if (parameter.getKey() == null || parameter.getKey().isEmpty()) {
                throw new IllegalArgumentException("a query name is empty");
            }
            if (parameter.getValue() == null) {
                throw new IllegalArgumentException("a query value is null");
            }
            url.append(separator);
            encode(parameter.getKey(), url);
            url.append('=');
            encode(parameter.getValue(), url);
            separator = "&";
        }
        return checked(base, url);
    }

    /**
     * Appends a pattern-checked path such as an advisory file path to the base's path: {@code /} separates its
     * segments and is kept, and each segment is percent-encoded as in {@link #resolve}.
     *
     * @throws IllegalArgumentException as for {@link #resolve}; a leading, trailing or double {@code /} makes an
     *                                  empty segment
     */
    public static URI path(URI base, String rawPath) {
        Objects.requireNonNull(rawPath, "rawPath");
        checkBase(base);
        StringBuilder url = start(base);
        for (String segment : rawPath.split("/", -1)) {
            appendSegment(url, segment);
        }
        return checked(base, url);
    }

    /**
     * Refuses a base that is not an absolute URL with a host and without user info, query or fragment. Anything
     * that records a base uses this one rule.
     *
     * @throws IllegalArgumentException with a fixed message that does not quote the base
     */
    public static void checkBase(URI base) {
        Objects.requireNonNull(base, "base");
        if (!base.isAbsolute() || base.isOpaque() || base.getHost() == null || base.getRawUserInfo() != null
                || base.getRawQuery() != null || base.getRawFragment() != null) {
            throw new IllegalArgumentException(
                    "the base must be an absolute URL with a host and without user info, query or fragment");
        }
    }

    /** The scheme, the authority and the base path without its trailing slash. */
    private static StringBuilder start(URI base) {
        String path = base.getRawPath() == null ? "" : base.getRawPath();
        if (path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        return new StringBuilder().append(base.getScheme()).append("://").append(base.getRawAuthority()).append(path);
    }

    private static void appendSegment(StringBuilder url, String segment) {
        if (segment == null || segment.isEmpty() || segment.equals(".") || segment.equals("..")) {
            throw new IllegalArgumentException("a path segment is empty, . or ..");
        }
        url.append('/');
        encode(segment, url);
    }

    private static void encode(String text, StringBuilder out) {
        if (text.codePoints().anyMatch(cp -> Character.getType(cp) == Character.SURROGATE)) {
            throw new IllegalArgumentException("a URL part holds a lone surrogate");
        }
        for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xFF;
            if (isUnreserved(c)) {
                out.append((char) c);
            } else {
                out.append('%').append(HEX[c >> 4]).append(HEX[c & 0xF]);
            }
        }
    }

    private static boolean isUnreserved(int c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                || c == '-' || c == '.' || c == '_' || c == '~';
    }

    /**
     * Parses the result and refuses it unless its scheme, host and port are the base's. The parser's own message
     * would quote the text, so it is not kept.
     */
    private static URI checked(URI base, StringBuilder url) {
        URI result;
        try {
            result = new URI(url.toString());
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("the URL does not parse");
        }
        boolean sameScheme = base.getScheme().toLowerCase(Locale.ROOT)
                .equals(result.getScheme() == null ? null : result.getScheme().toLowerCase(Locale.ROOT));
        boolean sameHost = result.getHost() != null && base.getHost().equalsIgnoreCase(result.getHost());
        if (!sameScheme || !sameHost || base.getPort() != result.getPort() || result.getRawUserInfo() != null) {
            throw new IllegalArgumentException("the URL leaves the base's scheme, host or port");
        }
        return result;
    }
}
