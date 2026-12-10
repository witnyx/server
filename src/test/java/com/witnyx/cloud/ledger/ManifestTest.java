package com.witnyx.cloud.ledger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The manifest is evidence: its canonical bytes are the artefact the entry names, and the ledger reads them back.
 * So the text is pinned exactly, a parse gives back an equal manifest, and anything not written by
 * {@link Manifest#canonical()} is refused.
 */
class ManifestTest {

    private static final String REQUEST = "a".repeat(64);
    private static final String BODY = "b".repeat(64);
    private static final String SECRET = "SECRET-FEED-TEXT";

    private static final Manifest.Item QUERY = new Manifest.Item("query-0001", "POST",
            "https://api.osv.dev/v1/querybatch", null, REQUEST, BODY, 12, 200, null);
    private static final Manifest.Item MISSING = new Manifest.Item("GHSA-jfh8-c2jp-5v3q@2024-01-01T00:00:00Z", "GET",
            "https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q", "2024-01-01T00:00:00Z", null, null, null, 404,
            "http_status");

    private static final String CANONICAL = "{\"context\":{\"batch\":\"1\",\"environments\":\"production\"},"
            + "\"items\":["
            + "{\"at\":null,\"bytes\":12,\"failure\":null,\"httpStatus\":200,\"key\":\"query-0001\","
            + "\"method\":\"POST\",\"requestSha256\":\"" + REQUEST + "\",\"sha256\":\"" + BODY + "\","
            + "\"url\":\"https://api.osv.dev/v1/querybatch\"},"
            + "{\"at\":\"2024-01-01T00:00:00Z\",\"bytes\":null,\"failure\":\"http_status\",\"httpStatus\":404,"
            + "\"key\":\"GHSA-jfh8-c2jp-5v3q@2024-01-01T00:00:00Z\",\"method\":\"GET\",\"requestSha256\":null,"
            + "\"sha256\":null,\"url\":\"https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q\"}],"
            + "\"source\":\"osv\",\"v\":1}";

    @Test
    void theCanonicalTextIsPinned() {
        assertThat(manifest().canonical()).isEqualTo(CANONICAL);
    }

    @Test
    void aParseGivesBackAnEqualManifestAndTheSameBytes() {
        Manifest parsed = Manifest.parse(CANONICAL.getBytes(StandardCharsets.UTF_8));

        assertThat(parsed).isEqualTo(manifest());
        assertThat(parsed.items()).containsExactly(QUERY, MISSING);
        assertThat(parsed.canonical()).isEqualTo(CANONICAL);
    }

    @Test
    void itemsKeepCallOrderAndContextIsSorted() {
        Map<String, String> context = new LinkedHashMap<>();
        context.put("zeta", "3");
        context.put("Alpha", "1");
        context.put("beta", "2");
        List<Manifest.Item> items = List.of(stored("z-last"), stored("a-first"), stored("m-middle"));

        Manifest manifest = new Manifest("nvd", context, items);
        Manifest parsed = Manifest.parse(manifest.canonical().getBytes(StandardCharsets.UTF_8));

        assertThat(manifest.context().keySet()).containsExactly("Alpha", "beta", "zeta");
        assertThat(manifest.canonical()).startsWith("{\"context\":{\"Alpha\":\"1\",\"beta\":\"2\",\"zeta\":\"3\"}");
        assertThat(parsed.items()).extracting(Manifest.Item::key).containsExactly("z-last", "a-first", "m-middle");
    }

    @Test
    void anEmptyManifestIsCanonicalToo() {
        Manifest empty = new Manifest("euvd", Map.of(), List.of());

        assertThat(empty.canonical()).isEqualTo("{\"context\":{},\"items\":[],\"source\":\"euvd\",\"v\":1}");
        assertThat(Manifest.parse(empty.canonical().getBytes(StandardCharsets.UTF_8))).isEqualTo(empty);
    }

    /** The escape for U+0001 is built from '\\' and "u0001", as in CanonicalJson (AGENTS.md). */
    @Test
    void aStringIsEscapedAsJcsSays() {
        Manifest manifest = new Manifest("osv", Map.of("note", "a\"b\\c" + (char) 0x01 + (char) 0xE9), List.of());
        String escaped = "\"note\":\"a\\\"b\\\\c" + '\\' + "u0001" + (char) 0xE9 + "\"";

        assertThat(manifest.canonical()).contains(escaped);
        assertThat(Manifest.parse(manifest.canonical().getBytes(StandardCharsets.UTF_8))).isEqualTo(manifest);
    }

    /** JSON allows an escaped letter, but canonical JSON writes it plainly, so the text is not canonical. */
    @Test
    void parseRefusesAnEscapedLetter() {
        String text = "{\"context\":{},\"items\":[],\"source\":\"o" + '\\' + "u0073v\",\"v\":1}";

        assertThatThrownBy(() -> Manifest.parse(text.getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("manifest is not canonical JSON");
    }

    @Test
    void parseRefusesBytesThatAreNotUtf8() {
        byte[] bytes = CANONICAL.getBytes(StandardCharsets.UTF_8);
        bytes[bytes.length - 2] = (byte) 0xFF;

        assertThatThrownBy(() -> Manifest.parse(bytes))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("manifest is not UTF-8");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"v\":1,\"source\":\"osv\",\"context\":{},\"items\":[]}",
            "{\"context\":{}, \"items\":[],\"source\":\"osv\",\"v\":1}",
            "{\"context\":{},\"items\":[],\"source\":\"osv\",\"v\":1}\n",
            "{\"context\":{},\"context\":{},\"items\":[],\"source\":\"osv\",\"v\":1}",
            "{\"context\":{},\"items\":[],\"source\":\"osv\",\"v\":1.0}",
            "",
            "SECRET-FEED-TEXT"})
    void parseRefusesTextThatIsNotCanonical(String text) {
        assertThatThrownBy(() -> Manifest.parse(text.getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("manifest is not canonical JSON");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "[]",
            "{\"context\":{},\"items\":[],\"source\":\"osv\",\"v\":2}",
            "{\"context\":{},\"items\":[],\"source\":\"osv\"}",
            "{\"context\":{},\"extra\":1,\"items\":[],\"source\":\"osv\",\"v\":1}",
            "{\"context\":[],\"items\":[],\"source\":\"osv\",\"v\":1}",
            "{\"context\":{\"a\":1},\"items\":[],\"source\":\"osv\",\"v\":1}",
            "{\"context\":{},\"items\":{},\"source\":\"osv\",\"v\":1}",
            "{\"context\":{},\"items\":[\"SECRET-FEED-TEXT\"],\"source\":\"osv\",\"v\":1}",
            "{\"context\":{},\"items\":[{\"key\":\"k\"}],\"source\":\"osv\",\"v\":1}",
            "{\"context\":{},\"items\":[],\"source\":1,\"v\":1}",
            "{\"context\":{},\"items\":[{\"at\":null,\"bytes\":\"12\",\"failure\":null,\"httpStatus\":200,"
                    + "\"key\":\"k\",\"method\":\"GET\",\"requestSha256\":null,\"sha256\":null,"
                    + "\"url\":\"https://api.osv.dev/k\"}],\"source\":\"osv\",\"v\":1}",
            "{\"context\":{},\"items\":[{\"at\":null,\"bytes\":4294967296,\"failure\":null,\"httpStatus\":200,"
                    + "\"key\":\"k\",\"method\":\"GET\",\"requestSha256\":null,\"sha256\":null,"
                    + "\"url\":\"https://api.osv.dev/k\"}],\"source\":\"osv\",\"v\":1}"})
    void parseRefusesAnotherShape(String text) {
        assertThatThrownBy(() -> Manifest.parse(text.getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("manifest has an unexpected shape");
    }

    @Test
    void parseRefusesItemsThatBreakTheRulesWithoutQuotingThem() {
        String duplicateKeys = new Manifest("osv", Map.of(), List.of(stored("k1"), stored("k2"))).canonical()
                .replace("\"k2\"", "\"k1\"");
        String secretKey = new Manifest("osv", Map.of(), List.of(stored("k1"))).canonical()
                .replace("\"k1\"", "\"" + SECRET + " k1\"");

        assertThatThrownBy(() -> Manifest.parse(duplicateKeys.getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("manifest item keys must be unique");
        assertThatThrownBy(() -> Manifest.parse(secretKey.getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain(SECRET);
    }

    /**
     * Each case changes one value of a valid stored GET item ({@code key}, {@code GET}, a URL, no {@code at}, no
     * request, a body of 3 bytes, status 200, no failure) or of a valid failed one.
     */
    @ParameterizedTest
    @ValueSource(strings = {"key-empty", "key-space", "key-long", "method", "url-relative", "url-null",
            "url-bad", "at-empty", "at-slash", "get-with-request", "request-upper", "sha-upper", "bytes-negative",
            "status-low", "status-high", "failure-unknown", "stored-and-failed", "neither", "stored-without-bytes",
            "bytes-without-sha", "stored-404", "stored-no-status", "http-status-without-status"})
    void anItemThatBreaksARuleIsRefused(String problem) {
        assertThatThrownBy(() -> brokenItem(problem))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain(SECRET);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "OSV", "osv_test", "a234567890123456789012345678901234567890x"})
    void refusesABadSource(String source) {
        assertThatThrownBy(() -> new Manifest(source, Map.of(), List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("manifest source must match [a-z0-9-]{1,40}");
    }

    @Test
    void refusesABadContextMember() {
        assertThatThrownBy(() -> new Manifest("osv", Map.of("1st", "x"), List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("context name must match [A-Za-z][A-Za-z0-9._-]{0,63}");
        assertThatThrownBy(() -> new Manifest("osv", Map.of("note", "x".repeat(1025)), List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("context value must be at most 1024 characters of valid text");
        assertThatThrownBy(() -> new Manifest("osv", Map.of("note", SECRET + (char) 0xDC00), List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("context value must be at most 1024 characters of valid text");
    }

    @Test
    void refusesTwoItemsWithTheSameKey() {
        assertThatThrownBy(() -> new Manifest("osv", Map.of(), List.of(stored("k"), stored("k"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("manifest item keys must be unique");
    }

    private static Manifest manifest() {
        Map<String, String> context = new LinkedHashMap<>();
        context.put("environments", "production");
        context.put("batch", "1");
        return new Manifest("osv", context, List.of(QUERY, MISSING));
    }

    private static Manifest.Item stored(String key) {
        return new Manifest.Item(key, "GET", "https://api.osv.dev/" + key, null, null, BODY, 3, 200, null);
    }

    private static Manifest.Item brokenItem(String problem) {
        String url = "https://api.osv.dev/k";
        return switch (problem) {
            case "key-empty" -> new Manifest.Item("", "GET", url, null, null, BODY, 3, 200, null);
            case "key-space" -> new Manifest.Item(SECRET + " k", "GET", url, null, null, BODY, 3, 200, null);
            case "key-long" -> new Manifest.Item("k".repeat(301), "GET", url, null, null, BODY, 3, 200, null);
            case "method" -> new Manifest.Item("k", "PUT", url, null, null, BODY, 3, 200, null);
            case "url-relative" -> new Manifest.Item("k", "GET", "/v1/k", null, null, BODY, 3, 200, null);
            case "url-null" -> new Manifest.Item("k", "GET", null, null, null, BODY, 3, 200, null);
            case "url-bad" -> new Manifest.Item("k", "GET", "https://" + SECRET + " x/", null, null, BODY, 3, 200,
                    null);
            case "at-empty" -> new Manifest.Item("k", "GET", url, "", null, BODY, 3, 200, null);
            case "at-slash" -> new Manifest.Item("k", "GET", url, "2024/01/01", null, BODY, 3, 200, null);
            case "get-with-request" -> new Manifest.Item("k", "GET", url, null, REQUEST, BODY, 3, 200, null);
            case "request-upper" -> new Manifest.Item("k", "POST", url, null, "A".repeat(64), BODY, 3, 200, null);
            case "sha-upper" -> new Manifest.Item("k", "GET", url, null, null, "B".repeat(64), 3, 200, null);
            case "bytes-negative" -> new Manifest.Item("k", "GET", url, null, null, BODY, -1, 200, null);
            case "status-low" -> new Manifest.Item("k", "GET", url, null, null, null, null, 99, "http_status");
            case "status-high" -> new Manifest.Item("k", "GET", url, null, null, null, null, 600, "http_status");
            case "failure-unknown" -> new Manifest.Item("k", "GET", url, null, null, null, null, null, SECRET);
            case "stored-and-failed" -> new Manifest.Item("k", "GET", url, null, null, BODY, 3, 200, "network");
            case "neither" -> new Manifest.Item("k", "GET", url, null, null, null, null, 200, null);
            case "stored-without-bytes" -> new Manifest.Item("k", "GET", url, null, null, BODY, null, 200, null);
            case "bytes-without-sha" -> new Manifest.Item("k", "GET", url, null, null, null, 3, null, "network");
            case "stored-404" -> new Manifest.Item("k", "GET", url, null, null, BODY, 3, 404, null);
            case "stored-no-status" -> new Manifest.Item("k", "GET", url, null, null, BODY, 3, null, null);
            default -> new Manifest.Item("k", "GET", url, null, null, null, null, null, "http_status");
        };
    }
}
