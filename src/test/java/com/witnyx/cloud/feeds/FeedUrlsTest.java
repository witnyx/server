package com.witnyx.cloud.feeds;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Data fills path segments and query values only (ruling 14). Each case asserts the exact raw result and that
 * the scheme, host and port are the base's: no segment or value, however written, moves the request elsewhere.
 */
class FeedUrlsTest {

    private static final URI OSV = URI.create("https://api.osv.dev");
    private static final String SECRET = "SECRET-SEGMENT";

    @ParameterizedTest
    @ValueSource(strings = {"https://api.osv.dev", "https://api.osv.dev/"})
    void appendsSegmentsToABaseWithOrWithoutATrailingSlash(String base) {
        URI url = FeedUrls.resolve(URI.create(base), List.of("v1", "vulns", "GHSA-jfh8-c2jp-5v3q"), Map.of());

        assertThat(url).isEqualTo(URI.create("https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://feeds.example.org/mirror", "https://feeds.example.org/mirror/"})
    void keepsTheBasePath(String base) {
        URI url = FeedUrls.resolve(URI.create(base), List.of("v1", "vulns", "PYSEC-2021-19"), Map.of());

        assertThat(url.toString()).isEqualTo("https://feeds.example.org/mirror/v1/vulns/PYSEC-2021-19");
    }

    @Test
    void keepsAnExplicitPort() {
        URI url = FeedUrls.resolve(URI.create("http://127.0.0.1:8443/api"), List.of("search"), Map.of());

        assertThat(url.toString()).isEqualTo("http://127.0.0.1:8443/api/search");
        assertThat(url.getPort()).isEqualTo(8443);
    }

    /** The raw path each hostile segment becomes; the host is api.osv.dev every time. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "@evil.example             | /v1/vulns/%40evil.example",
            "//evil.example            | /v1/vulns/%2F%2Fevil.example",
            "evil.example:443          | /v1/vulns/evil.example%3A443",
            "%2F                       | /v1/vulns/%252F",
            "a/b                       | /v1/vulns/a%2Fb",
            "../..                     | /v1/vulns/..%2F..",
            "?x=1                      | /v1/vulns/%3Fx%3D1",
            "\"#f\"                    | /v1/vulns/%23f",
            "\"a b\"                   | /v1/vulns/a%20b",
            "...                       | /v1/vulns/...",
            "a~b_c-d.e                 | /v1/vulns/a~b_c-d.e",
            "https:%2F%2Fevil.example  | /v1/vulns/https%3A%252F%252Fevil.example"})
    void aSegmentCannotChangeTheHost(String segment, String rawPath) {
        URI url = FeedUrls.resolve(OSV, List.of("v1", "vulns", segment), Map.of());

        assertThat(url.getRawPath()).isEqualTo(rawPath);
        assertThat(url.getRawQuery()).isNull();
        assertThat(url.getRawFragment()).isNull();
        assertSameOrigin(url, OSV);
    }

    /** Non-ASCII text is percent-encoded as UTF-8 bytes; the code point is written as a number (AGENTS.md). */
    @Test
    void encodesNonAsciiAsUtf8Bytes() {
        String segment = "caf" + (char) 0xE9 + new String(Character.toChars(0x1F600));

        URI url = FeedUrls.resolve(OSV, List.of("v1", "vulns", segment), Map.of());

        assertThat(url.getRawPath()).isEqualTo("/v1/vulns/caf%C3%A9%F0%9F%98%80");
        assertSameOrigin(url, OSV);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", ".", ".."})
    void refusesAnEmptyOrDotSegment(String segment) {
        assertThatThrownBy(() -> FeedUrls.resolve(OSV, List.of("v1", segment), Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a path segment is empty, . or ..");
    }

    @Test
    void refusesANullSegment() {
        List<String> segments = new ArrayList<>(Arrays.asList("v1", null));

        assertThatThrownBy(() -> FeedUrls.resolve(OSV, segments, Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a path segment is empty, . or ..");
    }

    @Test
    void refusesALoneSurrogateWithoutQuotingIt() {
        String lone = SECRET + (char) 0xD800;

        assertThatThrownBy(() -> FeedUrls.resolve(OSV, List.of(lone), Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a URL part holds a lone surrogate");
        assertThatThrownBy(() -> FeedUrls.resolve(OSV, List.of("v1"), Map.of("q", lone)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a URL part holds a lone surrogate");
    }

    @Test
    void addsTheQueryInTheGivenOrder() {
        Map<String, String> query = new LinkedHashMap<>();
        query.put("text", "CVE-2021-44228");
        query.put("size", "100");
        URI base = URI.create("https://euvdservices.enisa.europa.eu");

        URI url = FeedUrls.resolve(base, List.of("api", "search"), query);

        assertThat(url.toString())
                .isEqualTo("https://euvdservices.enisa.europa.eu/api/search?text=CVE-2021-44228&size=100");
    }

    @Test
    void encodesQueryNamesAndValues() {
        Map<String, String> query = new LinkedHashMap<>();
        query.put("path", "advisories/github-reviewed/x.json");
        query.put("q", "a&b=c#d e+f@evil.example/");
        query.put("empty", "");

        URI url = FeedUrls.resolve(OSV, List.of("commits"), query);

        assertThat(url.getRawQuery()).isEqualTo("path=advisories%2Fgithub-reviewed%2Fx.json"
                + "&q=a%26b%3Dc%23d%20e%2Bf%40evil.example%2F&empty=");
        assertThat(url.getRawFragment()).isNull();
        assertSameOrigin(url, OSV);
    }

    @Test
    void allowsNoSegments() {
        URI url = FeedUrls.resolve(URI.create("https://api.example.org/data/"), List.of(), Map.of("page", "2"));

        assertThat(url.toString()).isEqualTo("https://api.example.org/data?page=2");
    }

    @Test
    void refusesAnEmptyQueryNameOrANullValue() {
        Map<String, String> nullValue = new LinkedHashMap<>();
        nullValue.put("q", null);

        assertThatThrownBy(() -> FeedUrls.resolve(OSV, List.of("v1"), Map.of("", "x")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a query name is empty");
        assertThatThrownBy(() -> FeedUrls.resolve(OSV, List.of("v1"), nullValue))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a query value is null");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "api.osv.dev",
            "/v1",
            "https://user:" + SECRET + "@api.osv.dev",
            "https://api.osv.dev?x=1",
            "https://api.osv.dev#f",
            "mailto:security@example.org",
            "https:///v1"})
    void refusesABaseThatIsNotAPlainAbsoluteUrl(String base) {
        assertThatThrownBy(() -> FeedUrls.resolve(URI.create(base), List.of("v1"), Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the base must be an absolute URL with a host and without user info, query or fragment");
        assertThatThrownBy(() -> FeedUrls.path(URI.create(base), "v1"))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain(SECRET);
    }

    @Test
    void aPathKeepsItsSlashesAndEncodesTheRest() {
        URI raw = URI.create("https://raw.githubusercontent.com");
        String path = "github/advisory-database/2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f/"
                + "advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json";

        URI url = FeedUrls.path(raw, path);

        assertThat(url.toString()).isEqualTo("https://raw.githubusercontent.com/" + path);
        assertSameOrigin(url, raw);
    }

    @Test
    void aPathEncodesReservedCharactersInsideItsSegments() {
        URI url = FeedUrls.path(URI.create("https://raw.example.org/base/"), "a b/c?d/e#f/@g:h/%2F");

        assertThat(url.getRawPath()).isEqualTo("/base/a%20b/c%3Fd/e%23f/%40g%3Ah/%252F");
        assertThat(url.getRawQuery()).isNull();
        assertThat(url.getRawFragment()).isNull();
        assertThat(url.getHost()).isEqualTo("raw.example.org");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "/a", "a/", "a//b", "a/./b", "a/../b", "..", "//evil.example/x"})
    void aPathRefusesEmptyAndDotSegments(String path) {
        assertThatThrownBy(() -> FeedUrls.path(URI.create("https://raw.example.org"), path))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a path segment is empty, . or ..");
    }

    private static void assertSameOrigin(URI url, URI base) {
        assertThat(url.getScheme()).isEqualTo(base.getScheme());
        assertThat(url.getHost()).isEqualTo(base.getHost());
        assertThat(url.getPort()).isEqualTo(base.getPort());
        assertThat(url.getRawUserInfo()).isNull();
    }
}
