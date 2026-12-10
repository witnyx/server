package com.witnyx.cloud.demo;

import org.jspecify.annotations.Nullable;
import tools.jackson.core.JacksonException;
import tools.jackson.core.util.DefaultIndenter;
import tools.jackson.core.util.DefaultPrettyPrinter;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectWriter;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * The demo's recording of the live feeds (plan M9c, ruling M9c-6): an {@code index.json} and, beside it, each body as
 * {@code bodies/<sha256>.json}. {@link #load} reads it from a class loader (the jar at run time) and checks every
 * body against the index; {@link #write} makes it, in one fixed order, so recording again gives a small diff.
 *
 * @param recordedAt when the live answers were recorded
 * @param exchanges  the recorded answers, ordered by URL, then request hash
 */
public record FeedSnapshot(Instant recordedAt, List<Exchange> exchanges, Map<String, byte[]> bodies) {

    /** The index's version. */
    public static final int VERSION = 1;

    /** The most body bytes a recording may hold. */
    public static final long MAX_TOTAL_BYTES = 16L << 20;

    /** Where the recording sits on the class path. */
    public static final String LOCATION = "demo/feeds/";

    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    private static final ObjectWriter WRITER = MAPPER.writer()
            .with(new DefaultPrettyPrinter().withObjectIndenter(new DefaultIndenter("  ", "\n")));

    /**
     * One recorded answer.
     *
     * @param method        the request's method
     * @param url           the real URL
     * @param requestSha256 the hash of the request's body, of no bytes for a GET
     * @param status        the answer's status
     * @param contentType   the answer's {@code Content-Type}, or null when it had none
     * @param sha256        the hash of the answer's body
     * @param bytes         the length of the answer's body
     */
    public record Exchange(String method, URI url, String requestSha256, int status, @Nullable String contentType,
                           String sha256, long bytes) {
    }

    /** Holds the loaded bodies; use {@link #load} to make a snapshot. */
    public FeedSnapshot {
        exchanges = List.copyOf(exchanges);
        bodies = Map.copyOf(bodies);
    }

    /** The exchanges of a snapshot that holds none yet. */
    FeedSnapshot(Instant recordedAt, List<Exchange> exchanges) {
        this(recordedAt, exchanges, Map.of());
    }

    /** The body of {@code exchange}. */
    public byte[] body(Exchange exchange) {
        byte[] body = bodies.get(exchange.sha256());
        if (body == null) {
            throw new IllegalArgumentException("no such exchange in this recording");
        }
        return body.clone();
    }

    /**
     * Reads the recording under {@code location} (ending in {@code /}).
     *
     * @throws IllegalStateException for another version, a body whose hash or length differs from the index, or a
     *                               total over {@link #MAX_TOTAL_BYTES}
     */
    public static FeedSnapshot load(ClassLoader loader, String location) {
        JsonNode index;
        try (InputStream in = loader.getResourceAsStream(location + "index.json")) {
            if (in == null) {
                throw new IllegalStateException("demo feeds: the recording's index is missing");
            }
            index = MAPPER.readTree(in.readAllBytes());
        } catch (IOException | JacksonException e) {
            throw new IllegalStateException("demo feeds: the recording's index cannot be read", e);
        }
        if (index.path("version").asInt(-1) != VERSION) {
            throw new IllegalStateException("demo feeds: the recording has another version than " + VERSION);
        }
        Instant recordedAt;
        List<Exchange> exchanges = new ArrayList<>();
        try {
            recordedAt = Instant.parse(index.path("recordedAt").asString(""));
            for (JsonNode node : index.path("exchanges")) {
                exchanges.add(new Exchange(node.path("method").asString(), URI.create(node.path("url").asString()),
                        node.path("requestSha256").asString(), node.path("status").asInt(),
                        node.path("contentType").isNull() ? null : node.path("contentType").asString(),
                        node.path("sha256").asString(), node.path("bytes").asLong(-1)));
            }
        } catch (DateTimeParseException | IllegalArgumentException e) {
            throw new IllegalStateException("demo feeds: the recording's index is malformed", e);
        }
        refuseRepeatedRequests(exchanges);
        Map<String, byte[]> bodies = new HashMap<>();
        Set<String> counted = new HashSet<>();
        long total = 0;
        for (Exchange exchange : exchanges) {
            if (!counted.add(exchange.sha256())) {
                continue;
            }
            total += Math.max(exchange.bytes(), 0);
            if (total > MAX_TOTAL_BYTES) {
                throw new IllegalStateException("demo feeds: the recording is over " + MAX_TOTAL_BYTES + " bytes");
            }
            bodies.put(exchange.sha256(), read(loader, location, exchange));
        }
        return new FeedSnapshot(recordedAt, exchanges, bodies);
    }

    /** One request has one answer: a second one would never be replayed. */
    private static void refuseRepeatedRequests(List<Exchange> exchanges) {
        Set<List<Object>> seen = new HashSet<>();
        for (Exchange exchange : exchanges) {
            if (!seen.add(List.of(exchange.method(), exchange.url(), exchange.requestSha256()))) {
                throw new IllegalStateException("demo feeds: two answers to the same request");
            }
        }
    }

    private static byte[] read(ClassLoader loader, String location, Exchange exchange) {
        byte[] body;
        try (InputStream in = loader.getResourceAsStream(location + "bodies/" + exchange.sha256() + ".json")) {
            if (in == null) {
                throw new IllegalStateException("demo feeds: a recorded body is missing");
            }
            body = in.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException("demo feeds: a recorded body cannot be read", e);
        }
        if (body.length != exchange.bytes() || !HttpExchanges.sha256(body).equals(exchange.sha256())) {
            throw new IllegalStateException("demo feeds: a recorded body does not match its hash or length");
        }
        return body;
    }

    /**
     * Writes {@code index.json} and the bodies under {@code directory}, after deleting its old {@code bodies/}.
     * Exchanges are ordered by URL, then request hash, then method.
     *
     * @throws IllegalArgumentException when a body does not match its exchange's hash and length
     */
    public static void write(Path directory, Instant recordedAt, Map<Exchange, byte[]> bodies) {
        List<Exchange> ordered = new ArrayList<>(bodies.keySet());
        ordered.sort(Comparator.comparing((Exchange e) -> e.url().toString())
                .thenComparing(Exchange::requestSha256).thenComparing(Exchange::method));
        ObjectNode root = MAPPER.createObjectNode();
        refuseRepeatedRequests(ordered);
        ArrayNode list = root.putArray("exchanges");
        root.put("recordedAt", recordedAt.toString());
        root.put("version", VERSION);
        try {
            Path folder = directory.resolve("bodies");
            deleteTree(folder);
            Files.createDirectories(folder);
            for (Exchange exchange : ordered) {
                byte[] body = bodies.get(exchange);
                if (body.length != exchange.bytes() || !HttpExchanges.sha256(body).equals(exchange.sha256())) {
                    throw new IllegalArgumentException("a body does not match its exchange");
                }
                Files.write(folder.resolve(exchange.sha256() + ".json"), body);
                ObjectNode node = list.addObject();
                node.put("bytes", exchange.bytes());
                node.put("contentType", exchange.contentType());
                node.put("method", exchange.method());
                node.put("requestSha256", exchange.requestSha256());
                node.put("sha256", exchange.sha256());
                node.put("status", exchange.status());
                node.put("url", exchange.url().toString());
            }
            Files.write(directory.resolve("index.json"),
                    (WRITER.writeValueAsString(root) + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new IllegalStateException("demo feeds: the recording cannot be written", e);
        }
    }

    private static void deleteTree(Path folder) throws IOException {
        if (!Files.exists(folder)) {
            return;
        }
        try (Stream<Path> paths = Files.walk(folder)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(path);
            }
        }
    }
}
