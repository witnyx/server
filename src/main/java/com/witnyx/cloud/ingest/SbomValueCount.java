package com.witnyx.cloud.ingest;

import com.witnyx.core.sbom.Purl;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.exc.StreamConstraintsException;
import tools.jackson.core.json.JsonFactory;

import javax.xml.XMLConstants;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.ByteArrayInputStream;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Counts an uploaded SBOM's values in one streaming pass, before the core builds its tree of the whole document
 * (plan C5B1, ruling W15). The core reads JSON and XML into a full tree, so a document of many tiny values within the
 * byte cap could need more heap than the service has; past a cap the upload is refused instead. The same pass refuses
 * what would cost the core far more than its size (rulings R3, R7, R23 and R24): one string or text longer than
 * {@link #MAX_STRING} characters; an SPDX document that describes more than {@link #MAX_DESCRIBED} elements, or so
 * many long ones that the core's search of them passes {@link #MAX_DESCRIBED_WORK}; a package URL with more than
 * {@link #MAX_PURL_SLASHES} slashes after its scheme; dependency refs whose hash codes would make the core's immutable
 * set of them probe more than {@link #MAX_REF_PROBES}; and more than {@link #MAX_SAME_HASH} package URLs with one hash
 * code.
 *
 * <p>The pass reads the bytes as the core will: XML when the core would read XML, JSON otherwise, with parsers that
 * accept at least what the core's accept. When the pass cannot read the bytes, it counts what it read before the
 * problem and leaves the answer to the core, which then fails at the same place or earlier, so a malformed SBOM keeps
 * its answer and the core never builds more than the pass counted.
 */
final class SbomValueCount {

    /**
     * The JSON nesting the pass allows: Jackson 2.23's default, which the core's mapper uses. More is the core's
     * failure to report; the token cap bounds what any nesting can cost the pass.
     */
    static final int JSON_MAX_DEPTH = 1000;
    /** The deepest XML nesting the core reads, plus one, as the core sets the JDK's limit. */
    static final int XML_DEPTH_LIMIT = 257;
    /**
     * The most characters of one JSON string, one XML attribute value, or one XML element's text summed over its
     * pieces (plan C5B1, ruling R3). The core's own limits are 20 million characters for JSON and none for XML.
     */
    static final int MAX_STRING = StrictJson.MAX_STRING_LENGTH;
    /**
     * The most elements an SPDX document may describe: its {@code documentDescribes} entries and its
     * {@code DESCRIBES} relationships together (plan C5B1, rulings R7 and R23). The core keeps them in a list and
     * searches it for each relationship, so its time grows with the square of their number.
     */
    static final int MAX_DESCRIBED = 10_000;
    /**
     * The most the described elements may number times their characters, trimmed (ruling R23). Each search compares
     * the new element with every one in the list, character by character when their lengths match, so this bounds the
     * characters compared: at most half of it.
     */
    static final long MAX_DESCRIBED_WORK = 100_000_000_000L;
    /**
     * The most slashes after {@code pkg:} at the start of a value. The core strips them one at a time, copying the
     * rest of the value each time, so its time grows with their number times the value's length.
     */
    static final int MAX_PURL_SLASHES = 16;
    /**
     * The most probes the core's immutable set of the dependency refs may make, its lookups included (ruling R24):
     * one for each filled slot it passes, and one more for each 32 characters it compares, about two nanoseconds
     * each. See {@link #probes}.
     */
    static final long MAX_REF_PROBES = 1_000_000_000;
    /**
     * The most package URLs with one hash code (ruling R24). The core keeps the components' package URLs in a hash
     * set, and package URLs cannot be ordered, so the set searches all of those that share a hash code.
     */
    static final int MAX_SAME_HASH = 64;

    /** Why the pass refuses an SBOM. */
    enum Over { VALUES, LONG_VALUE, DESCRIBED, PURL_SLASHES, REF_PROBES, PURL_HASHES }

    /**
     * What one pass found: the values counted, up to one past the cap; why it refused early, or null; and whether it
     * stopped where it could not read the bytes, leaving the answer to the core, whose parser fails there too or
     * earlier ({@code SbomParserParityTest}).
     */
    record Count(long values, Over over, boolean leftToTheCore) {

        Count(long values, Over over) {
            this(values, over, false);
        }
    }

    /** The JSON pass's limits: the core's nesting, and one string at most {@link #MAX_STRING} characters. */
    static final StreamReadConstraints JSON_LIMITS = StreamReadConstraints.builder()
            .maxNestingDepth(JSON_MAX_DEPTH)
            .maxStringLength(MAX_STRING)
            .build();

    private static final JsonFactory JSON = JsonFactory.builder().streamReadConstraints(JSON_LIMITS).build();
    private static final String SCHEME = "pkg:";

    private SbomValueCount() {
    }

    /** Whether {@link #check} refuses the SBOM. */
    static boolean exceeds(byte[] sbom, long maxJsonTokens, long maxXmlValues) {
        return check(sbom, maxJsonTokens, maxXmlValues) != null;
    }

    /**
     * Why the SBOM is refused, or null: more values than its format's cap (the tokens of its first JSON value, every
     * token, names and closing brackets included; or the start elements, attributes, namespace declarations, twice
     * each, and pieces of text of its XML document), or one of the costly shapes of the class comment. Null when the
     * pass cannot read the bytes.
     */
    static Over check(byte[] sbom, long maxJsonTokens, long maxXmlValues) {
        boolean xml = isXml(sbom);
        Count count = xml ? xml(sbom, maxXmlValues) : json(sbom, maxJsonTokens);
        if (count.over() != null) {
            return count.over();
        }
        return count.values() > (xml ? maxXmlValues : maxJsonTokens) ? Over.VALUES : null;
    }

    /**
     * The core's own test ({@code SbomLoader.firstContent} in 0.4.2): after an optional UTF-8 byte order mark at byte
     * 0, and then any number of ASCII space, tab, CR or LF, the next byte is {@code <}. There is no limit to the white
     * space, and no other character counts as white space.
     */
    static boolean isXml(byte[] sbom) {
        int i = sbom.length >= 3 && (sbom[0] & 0xFF) == 0xEF && (sbom[1] & 0xFF) == 0xBB && (sbom[2] & 0xFF) == 0xBF
                ? 3 : 0;
        while (i < sbom.length && (sbom[i] == ' ' || sbom[i] == '\t' || sbom[i] == '\n' || sbom[i] == '\r')) {
            i++;
        }
        return i < sbom.length && sbom[i] == '<';
    }

    /** The tokens of the first JSON value, counted up to one past {@code max}. */
    static long jsonTokens(byte[] sbom, long max) {
        return json(sbom, max).values();
    }

    /** The XML document's values, counted up to one past {@code max}. */
    static long xmlValues(byte[] sbom, long max) {
        return xml(sbom, max).values();
    }

    /** The dependency refs the pass probes, in order: those the core keys an SBOM's dependencies by. */
    static List<String> dependencyRefs(byte[] sbom) {
        return List.copyOf(refs(sbom).distinct());
    }

    /** The bom-refs the pass looks up among the dependency refs: every one in the SBOM, trimmed, not blank. */
    static List<String> bomRefs(byte[] sbom) {
        return List.copyOf(refs(sbom).lookups);
    }

    private static Refs refs(byte[] sbom) {
        Refs refs = new Refs();
        if (isXml(sbom)) {
            xml(sbom, Long.MAX_VALUE, refs);
        } else {
            json(sbom, Long.MAX_VALUE, refs);
        }
        return refs;
    }

    /**
     * Counts the first JSON value's tokens; the core's mapper reads that value only and ignores what follows it.
     * Every string is read, so Jackson's string limit applies (a string it only skipped would not be checked), and
     * its start is looked at for a package URL. Once the value is read whole and within the cap, the dependency refs
     * are probed.
     */
    static Count json(byte[] sbom, long max) {
        return json(sbom, max, new Refs());
    }

    private static Count json(byte[] sbom, long max, Refs refs) {
        long tokens = 0;
        JsonShape shape = new JsonShape(refs);
        try (JsonParser parser = JSON.createParser(ObjectReadContext.empty(), sbom)) {
            JsonToken token;
            while (tokens <= max && (token = parser.nextToken()) != null) {
                tokens++;
                Over over = shape.read(parser, token);
                if (over != null) {
                    return new Count(tokens, over);
                }
                if (shape.depth == 0) {
                    return new Count(tokens, tokens <= max ? shape.refs.finish() : null);
                }
            }
        } catch (StreamConstraintsException limit) {
            // A string over the limit; any other limit is the core's to report.
            if (limit.getOriginalMessage().startsWith("String value length")) {
                return new Count(tokens, Over.LONG_VALUE);
            }
            return new Count(tokens, null, true);
        } catch (JacksonException unreadable) {
            // The core decides; it fails here too, after reading no more than was counted.
            return new Count(tokens, null, true);
        }
        return new Count(tokens, null);
    }

    /**
     * Counts the start elements, attributes, namespace declarations (twice each: the parser keeps both the prefix and
     * the URI) and pieces of text inside elements: what the core's XML reader makes a node, a map entry or a text of.
     * A DOCTYPE or an entity reference ends the count, as the core refuses both. Once the document is read whole and
     * within the cap, the dependency refs are probed.
     */
    static Count xml(byte[] sbom, long max) {
        return xml(sbom, max, new Refs());
    }

    private static Count xml(byte[] sbom, long max, Refs refs) {
        long values = 0;
        int depth = 0;
        long[] text = new long[XML_DEPTH_LIMIT + 2];
        PurlStart[] purls = new PurlStart[XML_DEPTH_LIMIT + 2];
        StringBuilder[] purlText = new StringBuilder[XML_DEPTH_LIMIT + 2];
        // The core reads the refs of the root's first dependencies element: 0 before it, 1 inside it, 2 after it.
        int dependencies = 0;
        XMLStreamReader reader = null;
        try {
            reader = factory().createXMLStreamReader(new ByteArrayInputStream(sbom));
            while (values <= max && reader.hasNext()) {
                switch (reader.next()) {
                    case XMLStreamConstants.START_ELEMENT -> {
                        depth++;
                        if (depth >= text.length) {
                            return new Count(values, null, true);
                        }
                        text[depth] = 0;
                        if (purls[depth] == null) {
                            purls[depth] = new PurlStart();
                        }
                        purls[depth].reset();
                        String name = reader.getLocalName();
                        purlText[depth] = "purl".equals(name) ? new StringBuilder() : null;
                        if (depth == 2 && dependencies == 0 && "dependencies".equals(name)) {
                            dependencies = 1;
                        }
                        boolean dependency = depth == 3 && dependencies == 1 && "dependency".equals(name);
                        String ref = null;
                        values += 1 + reader.getAttributeCount() + 2L * reader.getNamespaceCount();
                        for (int i = 0; i < reader.getAttributeCount(); i++) {
                            String value = reader.getAttributeValue(i);
                            if (value.length() > MAX_STRING) {
                                return new Count(values, Over.LONG_VALUE);
                            }
                            String attribute = reader.getAttributeLocalName(i);
                            if ("ref".equals(attribute)) {
                                // the core keeps an element's attributes by local name, so the last one counts
                                ref = value;
                            } else if ("bom-ref".equals(attribute) && !value.isBlank()) {
                                refs.lookup(value.trim());
                            }
                        }
                        if (dependency) {
                            refs.ref(refs.element(null), ref == null || ref.isBlank() ? null : ref.trim());
                        }
                    }
                    case XMLStreamConstants.END_ELEMENT -> {
                        if (purlText[depth] != null) {
                            String purl = purlText[depth].toString().trim();
                            purlText[depth] = null;
                            Over over = purl.isEmpty() ? null : refs.purl(purl);
                            if (over != null) {
                                return new Count(values, over);
                            }
                        }
                        if (depth == 2 && dependencies == 1) {
                            dependencies = 2;
                        }
                        depth--;
                    }
                    case XMLStreamConstants.CHARACTERS, XMLStreamConstants.CDATA -> {
                        if (depth > 0) {
                            values++;
                            int length = reader.getTextLength();
                            text[depth] += length;
                            if (text[depth] > MAX_STRING) {
                                return new Count(values, Over.LONG_VALUE);
                            }
                            if (!purls[depth].feed(reader.getTextCharacters(), reader.getTextStart(), length)) {
                                return new Count(values, Over.PURL_SLASHES);
                            }
                            if (purlText[depth] != null) {
                                purlText[depth].append(reader.getTextCharacters(), reader.getTextStart(), length);
                            }
                        }
                    }
                    case XMLStreamConstants.DTD, XMLStreamConstants.ENTITY_REFERENCE -> {
                        return new Count(values, null, true);
                    }
                    default -> {
                        // comments, processing instructions and white space outside the root cost the core nothing
                    }
                }
            }
            if (values <= max) {
                return new Count(values, refs.finish());
            }
        } catch (XMLStreamException unreadable) {
            // The core decides; it fails here too, after reading no more than was counted.
            return new Count(values, null, true);
        } finally {
            close(reader);
        }
        return new Count(values, null);
    }

    /**
     * The core's StAX settings ({@code CycloneDxXmlReader.factory()}): no DTD, no external entity, no external DTD or
     * schema to fetch, namespace-aware, and the JDK's depth limit one level above the core's own.
     */
    static XMLInputFactory factory() {
        XMLInputFactory factory = XMLInputFactory.newDefaultFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        factory.setProperty(XMLInputFactory.IS_NAMESPACE_AWARE, true);
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.setProperty("jdk.xml.maxElementDepth", XML_DEPTH_LIMIT);
        return factory;
    }

    private static void close(XMLStreamReader reader) {
        if (reader != null) {
            try {
                reader.close();
            } catch (XMLStreamException ignored) {
                // nothing to release beyond the in-memory stream
            }
        }
    }

    /**
     * Follows a JSON document's shape far enough to read what the core reads at a cost. An SPDX document's described
     * elements: each entry of the root's {@code documentDescribes}, and each object of the root's
     * {@code relationships} whose last {@code relationshipType} is {@code DESCRIBES} and whose last
     * {@code relatedSpdxElement} is not blank, both trimmed as the core trims them. A CycloneDX document's dependency
     * refs: the last {@code ref} of each object in the root's last {@code dependencies} member. The core iterates an
     * object's members as it iterates an array's elements, so both count. Each string is checked on the way, and each
     * {@code bom-ref} and {@code purl} member anywhere is kept for {@link Refs}.
     */
    private static final class JsonShape {

        private final boolean[] array = new boolean[JSON_MAX_DEPTH + 2];
        /** The name of the member being read at each depth that is an object. */
        private final String[] member = new String[JSON_MAX_DEPTH + 2];
        private final PurlStart purl = new PurlStart();
        private final Refs refs;
        private int depth;
        private long described;
        private long describedChars;
        /** The relationship being read: whether its last type is DESCRIBES, and its last related element's length. */
        private boolean describes;
        private int describedLength;
        /** The dependency being read, as {@link Refs#element} keyed it. */
        private Object dependency;

        JsonShape(Refs refs) {
            this.refs = refs;
        }

        Over read(JsonParser parser, JsonToken token) {
            switch (token) {
                case PROPERTY_NAME -> {
                    member[depth] = parser.currentName();
                    return null;
                }
                case END_OBJECT, END_ARRAY -> {
                    if (depth == 3 && !array[3] && "relationships".equals(rootMember()) && describes
                            && describedLength > 0) {
                        described++;
                        describedChars += describedLength;
                    }
                    depth--;
                    return over();
                }
                default -> {
                    // a value: a scalar, or the start of an object or an array
                }
            }
            String root = rootMember();
            int start = 0;
            int end = 0;
            char[] chars = null;
            boolean string = token == JsonToken.VALUE_STRING;
            if (string) {
                // Reading the characters makes Jackson check the string's length against its limit, exactly.
                chars = parser.getStringCharacters();
                int offset = parser.getStringOffset();
                int length = parser.getStringLength();
                purl.reset();
                if (!purl.feed(chars, offset, length)) {
                    return Over.PURL_SLASHES;
                }
                start = trimStart(chars, offset, offset + length);
                end = trimEnd(chars, start, offset + length);
            }
            if (depth == 1 && "dependencies".equals(root)) {
                refs.restart();
            } else if (depth == 2 && "dependencies".equals(root)) {
                dependency = refs.element(array[2] ? null : member[2]);
            } else if (depth == 2 && "documentDescribes".equals(root)) {
                described++;
                describedChars += end - start;
            } else if (depth == 2 && "relationships".equals(root)) {
                describes = false;
                describedLength = 0;
            } else if (depth == 3 && !array[3] && "relationships".equals(root)) {
                if ("relationshipType".equals(member[3])) {
                    describes = string && "DESCRIBES".contentEquals(CharBuffer.wrap(chars, start, end - start));
                } else if ("relatedSpdxElement".equals(member[3])) {
                    describedLength = end - start;
                }
            } else if (depth == 3 && !array[3] && "dependencies".equals(root) && "ref".equals(member[3])) {
                refs.ref(dependency, end > start ? new String(chars, start, end - start) : null);
            }
            if (string && depth > 0 && !array[depth] && end > start) {
                if ("bom-ref".equals(member[depth])) {
                    refs.lookup(new String(chars, start, end - start));
                } else if ("purl".equals(member[depth])) {
                    Over over = refs.purl(new String(chars, start, end - start));
                    if (over != null) {
                        return over;
                    }
                }
            }
            if (token == JsonToken.START_OBJECT || token == JsonToken.START_ARRAY) {
                depth++;
                array[depth] = token == JsonToken.START_ARRAY;
                member[depth] = null;
            }
            return over();
        }

        /** The member of the root object being read, or null when the root is not an object. */
        private String rootMember() {
            return depth >= 1 && !array[1] ? member[1] : null;
        }

        private Over over() {
            return described > MAX_DESCRIBED || described * describedChars > MAX_DESCRIBED_WORK ? Over.DESCRIBED : null;
        }
    }

    /**
     * What the core puts in hashed collections that have no defence against keys sharing a hash code (ruling R24).
     *
     * <p>The core's {@code CycloneDxGraph} copies the dependency refs with {@code Set.copyOf}, an immutable set that
     * keeps them by open addressing: each ref goes in the first free slot at or after its hash code modulo twice the
     * refs' number. Refs whose hash codes share that remainder, or fill a run of slots, make each new ref, and each
     * component's lookup of its {@code bom-ref}, probe the whole run, so its time grows with the square of their
     * number. The pass keeps the refs the core keeps, in the core's order, and the hash codes and lengths of every
     * {@code bom-ref}, then counts the probes ({@link #probes}).
     *
     * <p>The core's {@code ProductParts} keeps the components' package URLs in a {@code HashSet}, whose bins become
     * trees: those order distinct hash codes, but a package URL cannot be ordered, so all those with one hash code
     * are searched one by one. The pass parses each {@code purl} as the core does and counts the distinct ones of each
     * hash code.
     */
    private static final class Refs {

        /** The dependencies read so far, by their index in an array or their member name in an object: each ref. */
        private Map<Object, String> elements = new LinkedHashMap<>();
        private final List<String> lookups = new ArrayList<>();
        private final Map<Integer, List<Purl>> purls = new HashMap<>();

        /** A later dependencies member: the core reads only the last. */
        void restart() {
            elements = new LinkedHashMap<>();
        }

        /** A new dependency, with no ref yet; the core keeps the last of an object's members with one name. */
        Object element(String memberName) {
            Object key = memberName == null ? Integer.valueOf(elements.size()) : memberName;
            elements.put(key, null);
            return key;
        }

        /** The dependency's ref, trimmed, or null when it is not text or is blank. */
        void ref(Object element, String ref) {
            elements.put(element, ref);
        }

        /** A bom-ref, trimmed and not blank, that the core may look up among the refs. */
        void lookup(String bomRef) {
            lookups.add(bomRef);
        }

        /** A package URL, trimmed and not blank: refused when it is the 65th distinct one with its hash code. */
        Over purl(String text) {
            Purl parsed = Purl.tryParse(text).orElse(null);
            if (parsed == null) {
                return null;
            }
            List<Purl> same = purls.computeIfAbsent(parsed.hashCode(), hash -> new ArrayList<>(1));
            if (!same.contains(parsed)) {
                same.add(parsed);
            }
            return same.size() > MAX_SAME_HASH ? Over.PURL_HASHES : null;
        }

        /** The refs the core keys its dependencies by, in its order. */
        Set<String> distinct() {
            Set<String> refs = new LinkedHashSet<>();
            for (String ref : elements.values()) {
                if (ref != null) {
                    refs.add(ref);
                }
            }
            return refs;
        }

        /** Whether the core's set of the refs would probe too much. */
        Over finish() {
            return probes(distinct(), lookups, MAX_REF_PROBES) > MAX_REF_PROBES ? Over.REF_PROBES : null;
        }
    }

    /**
     * The probes of {@code Set.copyOf(refs)} and of looking up each of {@code lookups} in it, counted until they pass
     * {@code budget}. With three refs or more the JDK's set is a table of twice their number of slots; it adds the refs
     * in the order of a {@code HashSet} of them, each in the first free slot from its hash code modulo the table's
     * length, calling {@code equals} on every filled slot it passes, and a lookup does the same until it finds its ref
     * or a free slot. A probe costs one, and one more for each 32 characters when the two lengths match, as
     * {@code String.equals} then compares the characters.
     */
    static long probes(Set<String> refs, List<String> lookups, long budget) {
        if (refs.size() < 3) {
            return 0;
        }
        Object[] order = new HashSet<>(refs).toArray();
        // Each slot's ref, with its hash code and its length (0 when the slot is free), read without following the ref.
        String[] table = new String[2 * order.length];
        int[] hashes = new int[table.length];
        int[] lengths = new int[table.length];
        long probes = 0;
        for (Object element : order) {
            String ref = (String) element;
            int slot = Math.floorMod(ref.hashCode(), table.length);
            while (lengths[slot] != 0) {
                probes += probe(lengths[slot], ref.length());
                if (probes > budget) {
                    return probes;
                }
                slot = slot + 1 == table.length ? 0 : slot + 1;
            }
            table[slot] = ref;
            hashes[slot] = ref.hashCode();
            lengths[slot] = ref.length();
        }
        for (String lookup : lookups) {
            int hash = lookup.hashCode();
            int slot = Math.floorMod(hash, table.length);
            while (lengths[slot] != 0) {
                probes += probe(lengths[slot], lookup.length());
                if (probes > budget) {
                    return probes;
                }
                if (hashes[slot] == hash && lengths[slot] == lookup.length() && table[slot].equals(lookup)) {
                    break;
                }
                slot = slot + 1 == table.length ? 0 : slot + 1;
            }
        }
        return probes;
    }

    /** What comparing a probed string with the one in a filled slot costs. */
    private static long probe(int filled, int probed) {
        return 1 + (filled == probed ? probed / 32 : 0);
    }

    /** The first character Java's {@code trim} keeps: after those at or below a space. */
    private static int trimStart(char[] chars, int from, int to) {
        int start = from;
        while (start < to && chars[start] <= ' ') {
            start++;
        }
        return start;
    }

    /** One past the last character Java's {@code trim} keeps. */
    private static int trimEnd(char[] chars, int from, int to) {
        int end = to;
        while (end > from && chars[end - 1] <= ' ') {
            end--;
        }
        return end;
    }

    /**
     * The start of one value as the core's package URL parser reads it: after the white space the core trims,
     * {@code pkg:}, then the slashes it strips one at a time. A value is fed in pieces.
     */
    static final class PurlStart {

        /** The characters of {@code pkg:} matched so far, or -1 once the value cannot start a costly package URL. */
        private int matched;
        private int slashes;

        void reset() {
            matched = 0;
            slashes = 0;
        }

        /** Reads more of the value; false once more than {@link #MAX_PURL_SLASHES} slashes follow the scheme. */
        boolean feed(char[] chars, int from, int length) {
            for (int i = from; i < from + length && matched >= 0; i++) {
                char c = chars[i];
                if (matched < SCHEME.length()) {
                    if (matched == 0 && c <= ' ') {
                        continue;
                    }
                    matched = c == SCHEME.charAt(matched) ? matched + 1 : -1;
                } else if (c == '/') {
                    if (++slashes > MAX_PURL_SLASHES) {
                        return false;
                    }
                } else {
                    matched = -1;
                }
            }
            return true;
        }
    }
}
