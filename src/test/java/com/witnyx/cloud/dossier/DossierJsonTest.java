package com.witnyx.cloud.dossier;

import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.core.report.TerminalText;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code dossier.json} v1 (plan C4 header): canonical JSON of the record tree, one line and a final newline,
 * pinned by {@code src/test/resources/dossier/golden-dossier.json}. {@link #goldenDossier()} is the fixed dossier
 * behind the golden file; later tasks may render it too.
 */
class DossierJsonTest {

    private static final String GOLDEN = "/dossier/golden-dossier.json";

    private static final UUID TENANT = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID SERVICE = UUID.fromString("22222222-2222-4222-8222-222222222222");
    private static final UUID DEPLOY_AT_START = UUID.fromString("33333333-3333-4333-8333-333333333301");
    private static final UUID DEPLOY_IN_PERIOD = UUID.fromString("33333333-3333-4333-8333-333333333302");
    private static final UUID FINDING_CLOSED = UUID.fromString("44444444-4444-4444-8444-444444444401");
    private static final UUID FINDING_OPEN = UUID.fromString("44444444-4444-4444-8444-444444444402");
    private static final UUID MESSAGE_FAILED = UUID.fromString("55555555-5555-4555-8555-555555555501");
    private static final UUID MESSAGE_ACCEPTED = UUID.fromString("55555555-5555-4555-8555-555555555502");
    private static final UUID MESSAGE_OPEN = UUID.fromString("55555555-5555-4555-8555-555555555503");
    private static final String NAMED_PERSON = "user:66666666-6666-4666-8666-666666666601";
    private static final String ERASED_PERSON = "user:66666666-6666-4666-8666-666666666602";

    private static final long TENANT_CHAIN = 42;
    private static final long SYSTEM_CHAIN = 1;

    /** An escape sequence that would turn a terminal red, and a right-to-left override. */
    private static final String TENANT_NAME = "Acme " + (char) 0x1B + "[31mWidgets" + (char) 0x202E + "Ltd";
    /** Printable non-ASCII text stays as it is: RFC 8785 writes it as UTF-8. */
    private static final String PERSON_NAME = "Dana M" + (char) 0x00FC + "ller";

    /** The fixed dossier of the golden file. */
    static Dossier goldenDossier() {
        return dossier(UnaryOperator.identity());
    }

    /**
     * The golden dossier, with {@code outside} applied to every string that {@code DossierJson} makes safe: the 23
     * customer strings and the history reference of the {@code DAY} sighting, which the file holds twice (as listed
     * and as exploited).
     */
    private static Dossier dossier(UnaryOperator<String> outside) {
        Instant from = Instant.parse("2026-11-01T00:00:00Z");
        Instant to = Instant.parse("2026-11-15T00:00:00Z");
        String service = "checkout-api";
        String production = "production";

        DeployRecord atStart = new DeployRecord(
                entry(3, "2026-10-28T09:00:00Z"), DEPLOY_AT_START, SERVICE, outside.apply(service),
                outside.apply(production), outside.apply("deploy"), outside.apply("a1b2c3d"),
                Instant.parse("2026-10-28T08:59:58.250Z"), hex("a1"), hex("b1"), null, 120, 118);
        DeployRecord inPeriod = new DeployRecord(
                entry(9, "2026-11-05T14:30:00.500Z"), DEPLOY_IN_PERIOD, SERVICE, outside.apply(service),
                outside.apply(production), outside.apply("deploy"), null, null, hex("a2"), hex("b2"), hex("c2"),
                121, 119);
        UploadGapRecord gap = new UploadGapRecord(
                entry(8, "2026-11-05T14:29:59.900Z"), SERVICE, outside.apply(production), outside.apply("deploy"),
                outside.apply("e4f5a6b"), Instant.parse("2026-11-05T13:10:00Z"), outside.apply("network timeout"));
        QuietPeriod quiet = new QuietPeriod(outside.apply(production), from,
                Instant.parse("2026-11-05T14:30:00.500Z"));

        SightingRecord kevDay = new SightingRecord("cisa-kev", "CVE-2024-12345", "reconstructed",
                Instant.parse("2024-06-12T00:00:00Z"), true, outside.apply("cisa-kev:dateAdded@3f2a9c1"), hex("d3"),
                1300, "body", hex("d3"));
        SightingRecord osvInstant = new SightingRecord("osv", "GHSA-4v7x-pqr2-9c3m", "observed",
                Instant.parse("2026-10-30T06:00:00.789Z"), false, null, hex("d1"), 1201, "manifest", hex("d2"));
        Instant opened = Instant.parse("2026-11-02T08:00:00Z");
        Instant accepted = Instant.parse("2026-11-02T09:05:00Z");
        Instant acknowledged = Instant.parse("2026-11-02T10:15:30.250Z");
        Instant fixed = Instant.parse("2026-11-05T14:30:00.500Z");
        FindingRecord closed = new FindingRecord(
                FINDING_CLOSED, SERVICE, outside.apply(service), outside.apply(production),
                List.of("CVE-2024-12345", "GHSA-4v7x-pqr2-9c3m"), false,
                new ComponentRef(DEPLOY_AT_START, 7, outside.apply("pkg:npm/left-pad@1.3.0")),
                entry(4, "2026-11-02T08:00:00Z"), false,
                List.of(new BasisRef("osv", "GHSA-4v7x-pqr2-9c3m", 1201)),
                List.of(),
                List.of(new AlertRecord(entry(5, "2026-11-02T08:05:00Z"), MESSAGE_FAILED, NAMED_PERSON,
                                outside.apply(PERSON_NAME), "new", "failed"),
                        new AlertRecord(entry(6, "2026-11-02T09:05:00Z"), MESSAGE_ACCEPTED, NAMED_PERSON,
                                outside.apply(PERSON_NAME), "new", "accepted")),
                new AckRecord(entry(7, "2026-11-02T10:15:30.250Z"), MESSAGE_ACCEPTED, NAMED_PERSON,
                        outside.apply(PERSON_NAME)),
                new CloseRecord(entry(10, "2026-11-05T15:00:00Z"), "fixed", DEPLOY_IN_PERIOD, fixed),
                new ClockRecord(opened, accepted, acknowledged, fixed, Duration.between(accepted, acknowledged),
                        Duration.between(accepted, fixed), ClockRecord.FROM_ALERT),
                new KnownWhenRecord(List.of("CVE-2024-12345", "GHSA-4v7x-pqr2-9c3m"), List.of(kevDay, osvInstant),
                        kevDay));
        FindingRecord open = new FindingRecord(
                FINDING_OPEN, SERVICE, outside.apply(service), outside.apply(production),
                List.of("CVE-2026-55555"), true,
                new ComponentRef(DEPLOY_IN_PERIOD, 12, outside.apply("pkg:maven/org.example/parser@2.0.1")),
                entry(11, "2026-11-06T08:00:00Z"), true,
                List.of(new BasisRef("ghsa", "GHSA-8q2w-m3x9-r7vf", 1250)),
                List.of(new NotAffectedRecord(entry(13, "2026-11-07T12:00:00Z"), DEPLOY_IN_PERIOD, hex("c2"), 0)),
                List.of(new AlertRecord(entry(12, "2026-11-06T08:05:00Z"), MESSAGE_OPEN, ERASED_PERSON, null,
                        "exploited", "accepted")),
                null, null,
                new ClockRecord(Instant.parse("2026-11-06T08:00:00Z"), Instant.parse("2026-11-06T08:05:00Z"), null,
                        null, null, null, null),
                null);

        List<SourceCoverage> coverage = List.of(
                new SourceCoverage("osv", Instant.parse("2026-09-01T06:00:00Z"), 1001L, 13, List.of(
                        new CoverageGap("missed", Instant.parse("2026-11-03T00:00:00Z"),
                                Instant.parse("2026-11-04T06:00:00Z"), null, 0, 0),
                        new CoverageGap("unavailable", Instant.parse("2026-11-08T06:00:00Z"),
                                Instant.parse("2026-11-08T06:00:00Z"), 1280L, 0, 0),
                        new CoverageGap("partial", Instant.parse("2026-11-09T06:00:00Z"),
                                Instant.parse("2026-11-09T06:00:00Z"), 1290L, 2, 5),
                        new CoverageGap("invalid", Instant.parse("2026-11-10T06:00:00Z"),
                                Instant.parse("2026-11-10T06:00:00Z"), 1295L, 0, 0))),
                new SourceCoverage("euvd", null, null, 0, List.of(new CoverageGap("missed", from, to, null, 0, 0))));
        AnchorRecord anchor = new AnchorRecord(7, hex("e1"), 5, "test-tsa", true,
                Instant.parse("2026-11-07T13:00:00.456Z"), hex("e2"), hex("e3"), List.of(
                        new LeafRecord(SYSTEM_CHAIN, 1250, hex("c5"), 0, List.of(hex("f1"), hex("f2"), hex("f3"))),
                        new LeafRecord(TENANT_CHAIN, 13, hex("13"), 3, List.of(hex("f4"), hex("f5"), hex("f6")))));

        return new Dossier(
                Instant.parse("2026-11-17T10:00:00.123456789Z"),
                new TenantRef(TENANT, outside.apply(TENANT_NAME), TENANT_CHAIN),
                DossierScope.service(SERVICE, from, to),
                outside.apply(service),
                new ChainRef(TENANT_CHAIN, 17, hex("17")),
                List.of(atStart, inPeriod),
                List.of(DEPLOY_AT_START),
                List.of(quiet),
                List.of(gap),
                List.of(closed, open),
                coverage,
                List.of(new EntryAnchoring(SYSTEM_CHAIN, 1300, null, null),
                        new EntryAnchoring(TENANT_CHAIN, 7, 7L, 7L)),
                List.of(anchor),
                List.of(1201L, 1250L, 1300L));
    }

    /** A tenant entry whose hash is its two-digit seq repeated, so the golden file is easy to read. */
    private static EntryRef entry(long seq, String recordedAt) {
        return new EntryRef(TENANT_CHAIN, seq, hex(String.format("%02d", seq)), Instant.parse(recordedAt));
    }

    private static String hex(String pair) {
        return pair.repeat(32);
    }

    @Test
    void writesTheGoldenFileByteForByte() {
        byte[] written = DossierJson.write(goldenDossier());
        byte[] golden = resource(GOLDEN);

        assertThat(new String(written, StandardCharsets.UTF_8)).isEqualTo(new String(golden, StandardCharsets.UTF_8));
        assertThat(written).isEqualTo(golden);
    }

    @Test
    void writesOneCanonicalLineEndingInANewline() {
        byte[] written = DossierJson.write(goldenDossier());
        String text = new String(written, StandardCharsets.UTF_8);

        assertThat(written[written.length - 1]).isEqualTo((byte) '\n');
        assertThat(text.chars().filter(c -> c == '\n').count()).isEqualTo(1);
        String json = text.substring(0, text.length() - 1);
        assertThat(CanonicalJson.canonicalize(CanonicalJson.parse(json))).isEqualTo(json);
    }

    /** Every object's keys are its record's component names; the root adds the format, statement and limitations. */
    @Test
    void keysAreTheRecordComponentNames() {
        Map<String, Object> root = parse(DossierJson.write(goldenDossier()));
        Map<String, Object> closed = map(list(root.get("findings")).get(0));
        Map<String, Object> knownWhen = map(closed.get("knownWhen"));
        Map<String, Object> coverage = map(list(root.get("coverage")).get(0));
        Map<String, Object> anchor = map(list(root.get("anchors")).get(0));

        Set<String> rootKeys = new LinkedHashSet<>(names(Dossier.class));
        rootKeys.addAll(List.of("dossier", "statement", "limitations"));
        assertThat(root.keySet()).containsExactlyInAnyOrderElementsOf(rootKeys);
        assertKeys(root.get("tenant"), TenantRef.class);
        assertKeys(root.get("scope"), DossierScope.class);
        assertKeys(root.get("chain"), ChainRef.class);
        assertKeys(list(root.get("deploys")).get(0), DeployRecord.class);
        assertKeys(map(list(root.get("deploys")).get(0)).get("entry"), EntryRef.class);
        assertKeys(list(root.get("quietPeriods")).get(0), QuietPeriod.class);
        assertKeys(list(root.get("uploadGaps")).get(0), UploadGapRecord.class);
        assertKeys(closed, FindingRecord.class);
        assertKeys(closed.get("component"), ComponentRef.class);
        assertKeys(list(closed.get("basis")).get(0), BasisRef.class);
        assertKeys(list(closed.get("alerts")).get(0), AlertRecord.class);
        assertKeys(closed.get("acknowledged"), AckRecord.class);
        assertKeys(closed.get("closed"), CloseRecord.class);
        assertKeys(closed.get("clock"), ClockRecord.class);
        assertKeys(knownWhen, KnownWhenRecord.class);
        assertKeys(list(knownWhen.get("listed")).get(0), SightingRecord.class);
        assertKeys(list(map(list(root.get("findings")).get(1)).get("notAffected")).get(0), NotAffectedRecord.class);
        assertKeys(coverage, SourceCoverage.class);
        assertKeys(list(coverage.get("gaps")).get(0), CoverageGap.class);
        assertKeys(list(root.get("anchoring")).get(0), EntryAnchoring.class);
        assertKeys(anchor, AnchorRecord.class);
        assertKeys(list(anchor.get("leaves")).get(0), LeafRecord.class);
    }

    @Test
    void writesTimesDatesDurationsAndIdsAsTheFormatSays() {
        Map<String, Object> root = parse(DossierJson.write(goldenDossier()));
        Map<String, Object> closed = map(list(root.get("findings")).get(0));
        Map<String, Object> knownWhen = map(closed.get("knownWhen"));
        Map<String, Object> clock = map(closed.get("clock"));
        Map<String, Object> openClock = map(map(list(root.get("findings")).get(1)).get("clock"));

        assertThat(root).containsEntry("dossier", 1L).containsEntry("statement", Dossier.STATEMENT)
                .containsEntry("limitations", Dossier.LIMITATIONS)
                .containsEntry("generatedAt", "2026-11-17T10:00:00.123Z");
        assertThat(map(root.get("scope"))).containsEntry("kind", "service")
                .containsEntry("service", SERVICE.toString()).containsEntry("from", "2026-11-01T00:00:00.000Z");
        assertThat(map(knownWhen.get("exploited"))).containsEntry("asOf", "2024-06-12")
                .containsEntry("dayPrecision", true);
        assertThat(map(list(knownWhen.get("listed")).get(1))).containsEntry("asOf", "2026-10-30T06:00:00.789Z")
                .containsEntry("historyRef", null);
        assertThat(clock).containsEntry("timeToAcknowledge", "PT1H10M30.25S")
                .containsEntry("timeToFix", "PT77H25M0.5S").containsEntry("fixMeasuredFrom", "alert");
        assertThat(openClock).containsEntry("opened", "2026-11-06T08:00:00.000Z").containsEntry("closed", null)
                .containsEntry("timeToFix", null).containsEntry("fixMeasuredFrom", null);
    }

    /**
     * Every customer string, and the feed's history reference, passes {@code TerminalText.safe}: none of them
     * reaches the file with a raw control.
     */
    @Test
    void writesEveryOutsideStringMadeSafe() {
        String hostile = String.valueOf((char) 0x1B) + (char) 0x202E;
        String escaped = TerminalText.safe(hostile);

        Map<String, Object> root = parse(DossierJson.write(dossier(text -> text + hostile)));

        List<String> strings = new ArrayList<>();
        collectStrings(root, strings);
        assertThat(strings).noneMatch(s -> s.indexOf(0x1B) >= 0 || s.indexOf(0x202E) >= 0);
        assertThat(strings).filteredOn(s -> s.endsWith(escaped)).hasSize(25);
        assertThat(map(root.get("tenant")).get("name")).isEqualTo(TerminalText.safe(TENANT_NAME + hostile));
        Map<String, Object> knownWhen = map(map(list(root.get("findings")).get(0)).get("knownWhen"));
        assertThat(map(knownWhen.get("exploited")).get("historyRef"))
                .isEqualTo(TerminalText.safe("cisa-kev:dateAdded@3f2a9c1" + hostile));
    }

    @Test
    void writesAVulnerabilityScopeWithNoServiceOrPeriod() {
        Dossier dossier = new Dossier(Instant.parse("2026-11-17T10:00:00Z"), new TenantRef(TENANT, "Acme", 42),
                DossierScope.vulnerability("CVE-2024-12345"), null, new ChainRef(42, 0, null), List.of(), List.of(),
                List.of(), List.of(), List.of(), List.of(), List.of(), List.of(), List.of());

        Map<String, Object> root = parse(DossierJson.write(dossier));

        assertThat(map(root.get("scope"))).containsEntry("kind", "vulnerability")
                .containsEntry("vulnerability", "CVE-2024-12345").containsEntry("service", null)
                .containsEntry("from", null).containsEntry("to", null);
        assertThat(root).containsEntry("serviceName", null).containsEntry("deploys", List.of());
        assertThat(map(root.get("chain"))).containsEntry("headSeq", 0L).containsEntry("headHash", null);
    }

    private static void assertKeys(Object node, Class<? extends Record> type) {
        assertThat(map(node).keySet()).as(type.getSimpleName()).containsExactlyInAnyOrderElementsOf(names(type));
    }

    private static List<String> names(Class<? extends Record> type) {
        return Arrays.stream(type.getRecordComponents()).map(RecordComponent::getName).toList();
    }

    private static void collectStrings(Object node, List<String> strings) {
        switch (node) {
            case String s -> strings.add(s);
            case Map<?, ?> m -> m.values().forEach(value -> collectStrings(value, strings));
            case List<?> l -> l.forEach(value -> collectStrings(value, strings));
            case null, default -> {
            }
        }
    }

    private static Map<String, Object> parse(byte[] json) {
        return map(CanonicalJson.parse(new String(json, StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object node) {
        return (Map<String, Object>) node;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object node) {
        return (List<Object>) node;
    }

    private static byte[] resource(String name) {
        try (InputStream in = DossierJsonTest.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("missing test resource " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
