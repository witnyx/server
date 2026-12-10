package com.witnyx.cloud.demo;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The feed recording's format, and the committed recording against its rules (plan M9c, ruling M9c-6). */
class FeedSnapshotTest {

    private static final Instant RECORDED = Instant.parse("2026-12-05T10:15:30Z");

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @TempDir
    Path directory;

    static FeedSnapshot.Exchange exchange(String method, String url, byte[] requestBody, int status, byte[] body) {
        return new FeedSnapshot.Exchange(method, URI.create(url), HttpExchanges.sha256(requestBody), status,
                "application/json", HttpExchanges.sha256(body), body.length);
    }

    static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private FeedSnapshot load() throws IOException {
        try (URLClassLoader loader = new URLClassLoader(new URL[] {directory.getParent().toUri().toURL()}, null)) {
            return FeedSnapshot.load(loader, directory.getFileName() + "/");
        }
    }

    @Test
    void writeThenLoadGivesTheSameExchangesAndBodies() throws IOException {
        byte[] first = bytes("{\"a\":1}\r\n");
        byte[] second = bytes("{\"b\":2}");
        FeedSnapshot.Exchange one = exchange("GET", "https://example.test/a", new byte[0], 200, first);
        FeedSnapshot.Exchange two = exchange("POST", "https://example.test/b", bytes("q"), 404, second);
        FeedSnapshot.write(directory, RECORDED, Map.of(one, first, two, second));

        FeedSnapshot loaded = load();

        assertThat(loaded.recordedAt()).isEqualTo(RECORDED);
        assertThat(loaded.exchanges()).containsExactly(one, two);
        assertThat(loaded.body(one)).isEqualTo(first);
        assertThat(loaded.body(two)).isEqualTo(second);
        assertThat(directory.resolve("bodies").resolve(one.sha256() + ".json")).exists();
    }

    @Test
    void writeDeletesTheOldBodies() throws IOException {
        byte[] old = bytes("old");
        FeedSnapshot.Exchange gone = exchange("GET", "https://example.test/old", new byte[0], 200, old);
        FeedSnapshot.write(directory, RECORDED, Map.of(gone, old));
        byte[] fresh = bytes("fresh");
        FeedSnapshot.Exchange kept = exchange("GET", "https://example.test/new", new byte[0], 200, fresh);

        FeedSnapshot.write(directory, RECORDED, Map.of(kept, fresh));

        assertThat(directory.resolve("bodies").resolve(gone.sha256() + ".json")).doesNotExist();
        assertThat(load().exchanges()).containsExactly(kept);
    }

    @Test
    void aBodyThatDoesNotMatchItsHashIsRefused() throws IOException {
        byte[] body = bytes("{\"a\":1}");
        FeedSnapshot.Exchange exchange = exchange("GET", "https://example.test/a", new byte[0], 200, body);
        FeedSnapshot.write(directory, RECORDED, Map.of(exchange, body));
        Files.write(directory.resolve("bodies").resolve(exchange.sha256() + ".json"), bytes("{\"a\":2}"));

        assertThatThrownBy(this::load).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void aBodyOfAnotherLengthIsRefused() throws IOException {
        byte[] body = bytes("{\"a\":1}");
        FeedSnapshot.Exchange exchange = exchange("GET", "https://example.test/a", new byte[0], 200, body);
        FeedSnapshot.Exchange lying = new FeedSnapshot.Exchange(exchange.method(), exchange.url(),
                exchange.requestSha256(), 200, "application/json", exchange.sha256(), body.length + 1);
        FeedSnapshot.write(directory, RECORDED, Map.of(exchange, body));
        String index = Files.readString(directory.resolve("index.json"))
                .replace("\"bytes\" : " + body.length, "\"bytes\" : " + lying.bytes());
        Files.writeString(directory.resolve("index.json"), index);

        assertThat(index).contains("\"bytes\" : " + lying.bytes());
        assertThatThrownBy(this::load).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void aTotalOverTheCapIsRefused() throws IOException {
        byte[] big = new byte[(int) (FeedSnapshot.MAX_TOTAL_BYTES / 2) + 1];
        byte[] other = new byte[big.length];
        other[0] = 1;
        FeedSnapshot.write(directory, RECORDED, Map.of(
                exchange("GET", "https://example.test/a", new byte[0], 200, big), big,
                exchange("GET", "https://example.test/b", new byte[0], 200, other), other));

        assertThatThrownBy(this::load).isInstanceOf(IllegalStateException.class).hasMessageContaining("over");
    }

    @Test
    void writeRefusesTwoAnswersToOneRequest() {
        byte[] first = bytes("{\"a\":1}");
        byte[] second = bytes("{\"a\":2}");
        Map<FeedSnapshot.Exchange, byte[]> bodies = Map.of(
                exchange("GET", "https://example.test/a", new byte[0], 200, first), first,
                exchange("GET", "https://example.test/a", new byte[0], 200, second), second);

        assertThatThrownBy(() -> FeedSnapshot.write(directory, RECORDED, bodies))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("same request");
    }

    @Test
    void loadRefusesTwoAnswersToOneRequest() throws IOException {
        byte[] first = bytes("{\"a\":1}");
        byte[] second = bytes("{\"a\":2}");
        FeedSnapshot.write(directory, RECORDED, Map.of(
                exchange("GET", "https://example.test/a", new byte[0], 200, first), first,
                exchange("GET", "https://example.test/b", new byte[0], 200, second), second));
        Files.writeString(directory.resolve("index.json"),
                Files.readString(directory.resolve("index.json")).replace("example.test/b", "example.test/a"));

        assertThatThrownBy(this::load).isInstanceOf(IllegalStateException.class).hasMessageContaining("same request");
    }

    @Test
    void anotherVersionIsRefused() throws IOException {
        FeedSnapshot.write(directory, RECORDED, Map.of());
        Files.writeString(directory.resolve("index.json"),
                Files.readString(directory.resolve("index.json")).replace("\"version\" : 1", "\"version\" : 2"));

        assertThatThrownBy(this::load).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void theIndexIsOrderedByUrlThenRequestHash() throws IOException {
        byte[] body = bytes("{}");
        Map<FeedSnapshot.Exchange, byte[]> bodies = new LinkedHashMap<>();
        FeedSnapshot.Exchange c = exchange("GET", "https://example.test/c", new byte[0], 200, body);
        FeedSnapshot.Exchange b2 = exchange("POST", "https://example.test/b", bytes("2"), 200, body);
        FeedSnapshot.Exchange b1 = exchange("POST", "https://example.test/b", bytes("1"), 200, body);
        FeedSnapshot.Exchange a = exchange("GET", "https://example.test/a", new byte[0], 200, body);
        for (FeedSnapshot.Exchange each : List.of(c, b2, b1, a)) {
            bodies.put(each, body);
        }
        FeedSnapshot.write(directory, RECORDED, bodies);

        List<FeedSnapshot.Exchange> sameB = List.of(b1, b2).stream()
                .sorted(java.util.Comparator.comparing(FeedSnapshot.Exchange::requestSha256)).toList();
        assertThat(load().exchanges()).containsExactly(a, sameB.get(0), sameB.get(1), c);
    }

    @Test
    void theIndexIsPrettyPrintedWithSortedKeys() throws IOException {
        byte[] body = bytes("{}");
        FeedSnapshot.write(directory, RECORDED,
                Map.of(exchange("GET", "https://example.test/a", new byte[0], 200, body), body));

        String index = Files.readString(directory.resolve("index.json"));

        assertThat(index).contains("\n  \"exchanges\" : [ {").doesNotContain("\r");
        assertThat(index.indexOf("\"exchanges\"")).isLessThan(index.indexOf("\"recordedAt\""));
        assertThat(index.indexOf("\"recordedAt\"")).isLessThan(index.indexOf("\"version\""));
        assertThat(index.indexOf("\"bytes\"")).isLessThan(index.indexOf("\"contentType\""));
        assertThat(index.indexOf("\"status\"")).isLessThan(index.indexOf("\"url\""));
    }

    @Test
    void theCommittedRecordingLoads() {
        FeedSnapshot snapshot = committed();

        assertThat(snapshot.recordedAt()).isAfter(Instant.parse("2026-12-01T00:00:00Z"));
        assertThat(snapshot.exchanges()).isNotEmpty();
    }

    /** OSV, NVD and CISA's catalog, over {@code https} (decision 4); EUVD, ENISA's dump and GitHub stay out. */
    @Test
    void itsHostsAreTheThreeSources() {
        List<URI> urls = committed().exchanges().stream().map(FeedSnapshot.Exchange::url).toList();

        assertThat(urls).extracting(URI::getScheme).containsOnly("https");
        assertThat(urls).extracting(URI::getHost).containsOnly("api.osv.dev", "services.nvd.nist.gov", "www.cisa.gov")
                .contains("api.osv.dev", "services.nvd.nist.gov", "www.cisa.gov");
    }

    /** Only GitHub's advisories, under CC-BY 4.0: OSV's other sources have terms of their own (decision 4). */
    @Test
    void itsOsvRecordsAreGithubAdvisories() {
        List<String> records = committed().exchanges().stream()
                .map(exchange -> exchange.url().getPath())
                .filter(path -> path.startsWith("/v1/vulns/"))
                .map(path -> path.substring("/v1/vulns/".length()))
                .toList();

        assertThat(records).isNotEmpty().allSatisfy(id -> assertThat(id).startsWith("GHSA-"));
    }

    @Test
    void everyAnswerIsJson() {
        FeedSnapshot snapshot = committed();

        for (FeedSnapshot.Exchange exchange : snapshot.exchanges()) {
            assertThat(exchange.contentType()).as(exchange.url().toString()).startsWith("application/json");
            assertThat(JSON.readTree(snapshot.body(exchange)).isObject()).as(exchange.url().toString()).isTrue();
        }
    }

    @Test
    void itIsAtMost16MiB() {
        Map<String, Long> bodies = new HashMap<>();
        committed().exchanges().forEach(exchange -> bodies.put(exchange.sha256(), exchange.bytes()));

        assertThat(bodies.values().stream().mapToLong(Long::longValue).sum())
                .isPositive()
                .isLessThanOrEqualTo(16L * 1024 * 1024);
    }

    /**
     * {@code demo/SOURCES.md} names the recording's date and every recorded body, so a new recording does not ship
     * without its sources and terms.
     */
    @Test
    void sourcesNamesTheRecordingDateAndEveryBody() throws IOException {
        FeedSnapshot snapshot = committed();
        String sources;
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("demo/SOURCES.md")) {
            assertThat(in).isNotNull();
            sources = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }

        assertThat(sources).contains(snapshot.recordedAt().toString().substring(0, "yyyy-mm-dd".length()));
        assertThat(snapshot.exchanges())
                .allSatisfy(exchange -> assertThat(sources).contains("feeds/bodies/" + exchange.sha256() + ".json"));
    }

    private FeedSnapshot committed() {
        return FeedSnapshot.load(getClass().getClassLoader(), FeedSnapshot.LOCATION);
    }

    @Test
    void gitNeverConvertsTheRecording() throws IOException, InterruptedException {
        assertThat(gitTextAttribute("src/main/resources/demo/feeds/bodies/x.json")).endsWith("text: unset");
    }

    /**
     * The seeder uploads the SBOMs as they are on the class path, and each deploy records its SBOM's SHA-256, so a
     * checkout that changed their line endings would change the demo's data; {@code demo/SOURCES.md} says they are
     * copied unchanged.
     */
    @Test
    void gitNeverConvertsTheSboms() throws IOException, InterruptedException {
        for (String sbom : List.of(DemoSeeder.SBOM_A, DemoSeeder.SBOM_B)) {
            assertThat(gitTextAttribute("src/main/resources/" + sbom)).endsWith("text: unset");
        }
    }

    /** What {@code git check-attr text} says of a path in this repository. */
    private static String gitTextAttribute(String file) throws IOException, InterruptedException {
        Process git = new ProcessBuilder("git", "-C", Path.of(".").toString(), "check-attr", "text", "--", file)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        String out = new String(git.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();

        assertThat(git.waitFor()).isZero();
        return out;
    }
}
