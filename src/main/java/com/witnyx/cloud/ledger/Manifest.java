package com.witnyx.cloud.ledger;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.feeds.Failure;
import com.witnyx.cloud.json.CanonicalJson;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * The {@code manifest} artefact of a batch snapshot (ruling 17): what one run of per-record fetches asked and got,
 * item by item in call order. Its canonical JSON is
 * {@code {"v":1,"source":..,"context":{..},"items":[{"key","method","url","at","requestSha256","sha256","bytes",
 * "httpStatus","failure"}]}}, every item with all nine members (absent values are {@code null}).
 * <p>
 * An item either stored a body ({@code sha256} and {@code bytes} set, a 2xx {@code httpStatus}, no
 * {@code failure}) or failed ({@code failure} is a {@link Failure} wire name, {@code sha256} and {@code bytes} are
 * null). A POST item names its stored request body in {@code requestSha256}; a GET item never has one.
 * <p>
 * Messages are fixed text: a manifest is read back from storage, and its values come from feeds.
 */
public record Manifest(String source, Map<String, String> context, List<Item> items) {

    static final Pattern SOURCE = Pattern.compile("[a-z0-9-]{1,40}");
    static final Pattern KEY = Pattern.compile("[A-Za-z0-9._:@+/-]{1,300}");
    static final Pattern AT = Pattern.compile("[0-9A-Za-z:.+-]{1,64}");
    static final Pattern CONTEXT_NAME = Pattern.compile("[A-Za-z][A-Za-z0-9._-]{0,63}");
    static final int MAX_CONTEXT_VALUE = 1024;

    private static final Set<String> KEYS = Set.of("v", "source", "context", "items");
    private static final Set<String> ITEM_KEYS = Set.of(
            "key", "method", "url", "at", "requestSha256", "sha256", "bytes", "httpStatus", "failure");

    /**
     * @throws IllegalArgumentException for a source outside {@code [a-z0-9-]{1,40}}, a context name outside
     *                                  {@code [A-Za-z][A-Za-z0-9._-]{0,63}}, a context value longer than 1024
     *                                  characters or holding a lone surrogate, or two items with the same key
     */
    public Manifest {
        if (source == null || !SOURCE.matcher(source).matches()) {
            throw new IllegalArgumentException("manifest source must match [a-z0-9-]{1,40}");
        }
        Objects.requireNonNull(context, "context");
        Objects.requireNonNull(items, "items");
        Map<String, String> sorted = new TreeMap<>();
        for (Map.Entry<String, String> entry : context.entrySet()) {
            checkContext(entry.getKey(), entry.getValue());
            sorted.put(entry.getKey(), entry.getValue());
        }
        context = Collections.unmodifiableMap(sorted);
        items = List.copyOf(items);
        Set<String> keys = new HashSet<>();
        for (Item item : items) {
            if (!keys.add(item.key())) {
                throw new IllegalArgumentException("manifest item keys must be unique");
            }
        }
    }

    /**
     * One fetch of the run.
     *
     * @throws IllegalArgumentException for a value outside its pattern or range, or an item that is neither
     *                                  stored nor failed as the class comment says
     */
    public record Item(String key, String method, String url, String at, String requestSha256, String sha256,
                       Integer bytes, Integer httpStatus, String failure) {

        public Item {
            if (key == null || !KEY.matcher(key).matches()) {
                throw new IllegalArgumentException("item key must be 1 to 300 of [A-Za-z0-9._:@+/-]");
            }
            if (!"GET".equals(method) && !"POST".equals(method)) {
                throw new IllegalArgumentException("item method must be GET or POST");
            }
            checkUrl(url);
            if (at != null && !AT.matcher(at).matches()) {
                throw new IllegalArgumentException("item at must be 1 to 64 of [0-9A-Za-z:.+-]");
            }
            if (requestSha256 != null && (method.equals("GET") || !Sha256.isHex(requestSha256))) {
                throw new IllegalArgumentException("item requestSha256 must be a SHA-256 of a POST body");
            }
            if (sha256 != null && !Sha256.isHex(sha256)) {
                throw new IllegalArgumentException("item sha256 must be 64 lowercase hex characters");
            }
            if (bytes != null && bytes < 0) {
                throw new IllegalArgumentException("item bytes must not be negative");
            }
            if (httpStatus != null && (httpStatus < 100 || httpStatus > 599)) {
                throw new IllegalArgumentException("item httpStatus must be 100 to 599");
            }
            if (failure != null) {
                Failure.fromWireName(failure);
            }
            boolean stored = sha256 != null;
            if (stored == (failure != null) || stored != (bytes != null)) {
                throw new IllegalArgumentException("an item has either a stored body or a failure");
            }
            if (stored && (httpStatus == null || httpStatus < 200 || httpStatus > 299)) {
                throw new IllegalArgumentException("a stored item has a 2xx httpStatus");
            }
            if (Failure.HTTP_STATUS.wireName().equals(failure) && httpStatus == null) {
                throw new IllegalArgumentException("an http_status item has an httpStatus");
            }
        }

        private Map<String, Object> tree() {
            Map<String, Object> tree = new LinkedHashMap<>();
            tree.put("key", key);
            tree.put("method", method);
            tree.put("url", url);
            tree.put("at", at);
            tree.put("requestSha256", requestSha256);
            tree.put("sha256", sha256);
            tree.put("bytes", bytes);
            tree.put("httpStatus", httpStatus);
            tree.put("failure", failure);
            return tree;
        }

        private static void checkUrl(String url) {
            if (url == null) {
                throw new IllegalArgumentException("item url must be an absolute URL with a host");
            }
            try {
                URI uri = new URI(url);
                if (!uri.isAbsolute() || uri.getHost() == null) {
                    throw new IllegalArgumentException("item url must be an absolute URL with a host");
                }
            } catch (URISyntaxException e) {
                throw new IllegalArgumentException("item url must be an absolute URL with a host");
            }
        }
    }

    /** The RFC 8785 text of the manifest; its UTF-8 bytes are the artefact. */
    public String canonical() {
        List<Map<String, Object>> itemTrees = new ArrayList<>(items.size());
        for (Item item : items) {
            itemTrees.add(item.tree());
        }
        Map<String, Object> tree = new LinkedHashMap<>();
        tree.put("v", 1);
        tree.put("source", source);
        tree.put("context", context);
        tree.put("items", itemTrees);
        return CanonicalJson.canonicalize(tree);
    }

    /**
     * Reads a manifest back from its artefact bytes: strict UTF-8, canonical JSON exactly as {@link #canonical()}
     * writes it (so it re-serialises to the same bytes), version 1, exactly the members above.
     *
     * @throws IllegalArgumentException for anything else; the message never quotes the input
     */
    public static Manifest parse(byte[] canonicalJson) {
        Objects.requireNonNull(canonicalJson, "canonicalJson");
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(canonicalJson))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("manifest is not UTF-8");
        }
        Object tree;
        try {
            tree = CanonicalJson.parse(text);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("manifest is not canonical JSON");
        }
        if (!CanonicalJson.canonicalize(tree).equals(text)) {
            throw new IllegalArgumentException("manifest is not canonical JSON");
        }
        if (!(tree instanceof Map<?, ?> map) || !map.keySet().equals(KEYS) || !Long.valueOf(1).equals(map.get("v"))
                || !(map.get("source") instanceof String source)
                || !(map.get("context") instanceof Map<?, ?> context)
                || !(map.get("items") instanceof List<?> items)) {
            throw unexpectedShape();
        }
        Map<String, String> contextValues = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : context.entrySet()) {
            if (!(entry.getValue() instanceof String value)) {
                throw unexpectedShape();
            }
            contextValues.put((String) entry.getKey(), value);
        }
        List<Item> parsed = new ArrayList<>(items.size());
        for (Object item : items) {
            if (!(item instanceof Map<?, ?> fields) || !fields.keySet().equals(ITEM_KEYS)) {
                throw unexpectedShape();
            }
            parsed.add(new Item(string(fields, "key"), string(fields, "method"), string(fields, "url"),
                    string(fields, "at"), string(fields, "requestSha256"), string(fields, "sha256"),
                    integer(fields, "bytes"), integer(fields, "httpStatus"), string(fields, "failure")));
        }
        return new Manifest(source, contextValues, parsed);
    }

    /** Checks one context member, as {@link BatchRun#context} and the constructor do. */
    static void checkContext(String name, String value) {
        if (name == null || !CONTEXT_NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("context name must match [A-Za-z][A-Za-z0-9._-]{0,63}");
        }
        if (value == null || value.length() > MAX_CONTEXT_VALUE
                || value.codePoints().anyMatch(cp -> Character.getType(cp) == Character.SURROGATE)) {
            throw new IllegalArgumentException("context value must be at most 1024 characters of valid text");
        }
    }

    private static String string(Map<?, ?> fields, String key) {
        Object value = fields.get(key);
        if (value != null && !(value instanceof String)) {
            throw unexpectedShape();
        }
        return (String) value;
    }

    private static Integer integer(Map<?, ?> fields, String key) {
        Object value = fields.get(key);
        if (value == null) {
            return null;
        }
        if (!(value instanceof Long n) || n < Integer.MIN_VALUE || n > Integer.MAX_VALUE) {
            throw unexpectedShape();
        }
        return n.intValue();
    }

    private static IllegalArgumentException unexpectedShape() {
        return new IllegalArgumentException("manifest has an unexpected shape");
    }
}
