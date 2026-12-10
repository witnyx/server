package com.witnyx.cloud.dossier;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.RecordComponent;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The model's three rules, checked over one sample of every record but {@link DossierScope} (which has its own
 * test): a null is refused in every component the plan does not mark nullable, every list is copied, and every
 * instant is cut to milliseconds. Each sample sets its nullable components too, so that nulling one of them alone
 * is a real change.
 */
class DossierModelTest {

    private static final Instant T = Instant.parse("2026-11-17T10:00:00.123Z");
    private static final Instant RAW = Instant.parse("2026-11-17T10:00:00.123456789Z");
    private static final UUID ID = UUID.fromString("5b0f8a52-3c1d-4e2f-9a6b-7c8d9e0f1a2b");
    private static final String HASH = "ab".repeat(32);

    private static final TenantRef TENANT = new TenantRef(ID, "Acme", 42);
    private static final ChainRef CHAIN = new ChainRef(42, 17, HASH);
    private static final EntryRef ENTRY = new EntryRef(42, 7, HASH, T);
    private static final EntryAnchoring ANCHORING = new EntryAnchoring(42, 7, 3L, 4L);
    private static final DeployRecord DEPLOY = new DeployRecord(ENTRY, ID, ID, "web", "production", "deploy",
            "a1b2c3d", T, HASH, HASH, HASH, 12, 11);
    private static final QuietPeriod QUIET = new QuietPeriod("production", T, T.plusSeconds(86_400));
    private static final UploadGapRecord GAP = new UploadGapRecord(ENTRY, ID, "production", "deploy", "a1b2c3d", T,
            "timeout");
    private static final ComponentRef COMPONENT = new ComponentRef(ID, 3, "pkg:npm/left-pad@1.3.0");
    private static final BasisRef BASIS = new BasisRef("osv", "GHSA-aaaa-bbbb-cccc", 1201);
    private static final SightingRecord SIGHTING = new SightingRecord("cisa-kev", "CVE-2024-12345", "reconstructed",
            T, true, "cisa-kev:dateAdded@0123abcd", HASH, 1300, "body", HASH);
    private static final KnownWhenRecord KNOWN_WHEN = new KnownWhenRecord(List.of("CVE-2024-12345"),
            List.of(SIGHTING), SIGHTING);
    private static final NotAffectedRecord NOT_AFFECTED = new NotAffectedRecord(ENTRY, ID, HASH, 0);
    private static final AlertRecord ALERT = new AlertRecord(ENTRY, ID, "user:" + ID, "Dana", "new", "accepted");
    private static final AckRecord ACK = new AckRecord(ENTRY, ID, "user:" + ID, "Dana");
    private static final CloseRecord CLOSE = new CloseRecord(ENTRY, "fixed", ID, T);
    private static final ClockRecord CLOCK = new ClockRecord(T, T, T, T, Duration.ZERO, Duration.ZERO,
            ClockRecord.FROM_ALERT);
    private static final FindingRecord FINDING = new FindingRecord(ID, ID, "web", "production",
            List.of("CVE-2024-12345"), false, COMPONENT, ENTRY, true, List.of(BASIS), List.of(NOT_AFFECTED),
            List.of(ALERT), ACK, CLOSE, CLOCK, KNOWN_WHEN);
    private static final CoverageGap COVERAGE_GAP = new CoverageGap("partial", T, T, 1400L, 2, 5);
    private static final SourceCoverage COVERAGE = new SourceCoverage("osv", T, 1100L, 30, List.of(COVERAGE_GAP));
    private static final LeafRecord LEAF = new LeafRecord(42, 7, HASH, 1, List.of(HASH));
    private static final AnchorRecord ANCHOR = new AnchorRecord(3, HASH, 2, "test-tsa", true, T, HASH, HASH,
            List.of(LEAF));
    private static final Dossier DOSSIER = new Dossier(T, TENANT,
            DossierScope.service(ID, T, T.plusSeconds(86_400)), "web", CHAIN, List.of(DEPLOY), List.of(ID),
            List.of(QUIET), List.of(GAP), List.of(FINDING), List.of(COVERAGE), List.of(ANCHORING), List.of(ANCHOR),
            List.of(1201L));

    /** The plan's nullable components (header, "Interfaces between tasks", Task 1); every other one is required. */
    private static final Map<Class<?>, Set<String>> NULLABLE = Map.ofEntries(
            Map.entry(Dossier.class, Set.of("serviceName")),
            Map.entry(ChainRef.class, Set.of("headHash")),
            Map.entry(EntryAnchoring.class, Set.of("anchor", "qualifiedAnchor")),
            Map.entry(DeployRecord.class, Set.of("commit", "reportedAt", "report")),
            Map.entry(UploadGapRecord.class, Set.of("commit", "failedAt", "reason")),
            Map.entry(FindingRecord.class, Set.of("acknowledged", "closed", "knownWhen")),
            Map.entry(ComponentRef.class, Set.of("purl")),
            Map.entry(KnownWhenRecord.class, Set.of("exploited")),
            Map.entry(SightingRecord.class, Set.of("historyRef")),
            Map.entry(AlertRecord.class, Set.of("recipientName")),
            Map.entry(AckRecord.class, Set.of("name")),
            Map.entry(ClockRecord.class, Set.of("firstAcceptedAlert", "acknowledged", "closed", "timeToAcknowledge",
                    "timeToFix", "fixMeasuredFrom")),
            Map.entry(SourceCoverage.class, Set.of("firstSnapshot", "firstSnapshotSeq")),
            Map.entry(CoverageGap.class, Set.of("seq")),
            Map.entry(AnchorRecord.class, Set.of("trust")));

    static Stream<Named<Record>> samples() {
        return Stream.<Record>of(DOSSIER, TENANT, CHAIN, ENTRY, ANCHORING, DEPLOY, QUIET, GAP, FINDING, COMPONENT,
                        BASIS, KNOWN_WHEN, SIGHTING, NOT_AFFECTED, ALERT, ACK, CLOSE, CLOCK, COVERAGE, COVERAGE_GAP,
                        ANCHOR, LEAF)
                .map(sample -> Named.of(sample.getClass().getSimpleName(), sample));
    }

    static Stream<Named<Record>> samplesWithLists() {
        return samples().filter(sample -> hasComponentOfType(sample.getPayload(), List.class));
    }

    static Stream<Named<Record>> samplesWithInstants() {
        return samples().filter(sample -> hasComponentOfType(sample.getPayload(), Instant.class));
    }

    @ParameterizedTest
    @MethodSource("samples")
    void refusesNullInEveryComponentNotMarkedNullable(Record sample) throws Throwable {
        Set<String> nullable = NULLABLE.getOrDefault(sample.getClass(), Set.of());
        RecordComponent[] components = sample.getClass().getRecordComponents();
        for (int i = 0; i < components.length; i++) {
            if (components[i].getType().isPrimitive()) {
                continue;
            }
            Object[] args = values(sample);
            args[i] = null;
            String name = components[i].getName();
            if (nullable.contains(name)) {
                assertThat(components[i].getAccessor().invoke(construct(sample.getClass(), args))).as(name).isNull();
            } else {
                assertThatThrownBy(() -> construct(sample.getClass(), args)).as(name)
                        .isInstanceOf(NullPointerException.class).hasMessage(name);
            }
        }
    }

    /** A caller's list changed afterwards does not change the record, and the record's list cannot change. */
    @ParameterizedTest
    @MethodSource("samplesWithLists")
    void copiesEveryList(Record sample) throws Throwable {
        RecordComponent[] components = sample.getClass().getRecordComponents();
        for (int i = 0; i < components.length; i++) {
            if (components[i].getType() != List.class) {
                continue;
            }
            List<?> original = (List<?>) components[i].getAccessor().invoke(sample);
            List<Object> callers = new ArrayList<>(original);
            Object[] args = values(sample);
            args[i] = callers;
            List<?> kept = (List<?>) components[i].getAccessor().invoke(construct(sample.getClass(), args));
            callers.clear();
            assertThat(kept).as(components[i].getName()).isEqualTo(original);
            assertThatThrownBy(() -> kept.add(null)).isInstanceOf(UnsupportedOperationException.class);
        }
    }

    @ParameterizedTest
    @MethodSource("samplesWithInstants")
    void cutsEveryInstantToMilliseconds(Record sample) throws Throwable {
        RecordComponent[] components = sample.getClass().getRecordComponents();
        for (int i = 0; i < components.length; i++) {
            if (components[i].getType() != Instant.class) {
                continue;
            }
            Object[] args = values(sample);
            args[i] = RAW;
            Record cut = construct(sample.getClass(), args);
            assertThat(components[i].getAccessor().invoke(cut)).as(components[i].getName()).isEqualTo(T);
        }
    }

    @Test
    void withKnownWhenReplacesOnlyTheKnownWhen() {
        KnownWhenRecord other = new KnownWhenRecord(List.of("CVE-2024-99999"), List.of(), null);

        FindingRecord replaced = FINDING.withKnownWhen(other);
        FindingRecord cleared = FINDING.withKnownWhen(null);

        assertThat(replaced.knownWhen()).isEqualTo(other);
        assertThat(replaced).usingRecursiveComparison().ignoringFields("knownWhen").isEqualTo(FINDING);
        assertThat(cleared.knownWhen()).isNull();
        assertThat(cleared).usingRecursiveComparison().ignoringFields("knownWhen").isEqualTo(FINDING);
        assertThat(FINDING.knownWhen()).isEqualTo(KNOWN_WHEN);
    }

    @Test
    void clockNamesWhereTimeToFixIsMeasuredFrom() {
        assertThat(ClockRecord.FROM_ALERT).isEqualTo("alert");
        assertThat(ClockRecord.FROM_OPENED).isEqualTo("opened");
    }

    /** Spec section 4 and ruling 2: the statement verbatim; the limitations in the plan's order. */
    @Test
    void dossierCarriesTheFormatTheStatementAndTheLimitations() {
        assertThat(Dossier.FORMAT).isEqualTo(1);
        assertThat(Dossier.STATEMENT).isEqualTo("This record shows events as received and observed by the service. "
                + "It is not legal advice, and it does not show that a product was free of defects.");
        assertThat(Dossier.LIMITATIONS).hasSize(6);
        assertThat(Dossier.LIMITATIONS.getFirst()).startsWith("Times are the service's own recorded times");
        assertThat(Dossier.LIMITATIONS.getLast()).startsWith("An entry with no anchor was not yet timestamped");
    }

    private static boolean hasComponentOfType(Record sample, Class<?> type) {
        return Arrays.stream(sample.getClass().getRecordComponents()).anyMatch(c -> c.getType() == type);
    }

    private static Object[] values(Record sample) throws ReflectiveOperationException {
        RecordComponent[] components = sample.getClass().getRecordComponents();
        Object[] values = new Object[components.length];
        for (int i = 0; i < components.length; i++) {
            values[i] = components[i].getAccessor().invoke(sample);
        }
        return values;
    }

    /** Calls the canonical constructor and rethrows what it threw. */
    private static Record construct(Class<?> type, Object[] args) throws Throwable {
        Class<?>[] types = Arrays.stream(type.getRecordComponents()).map(RecordComponent::getType)
                .toArray(Class<?>[]::new);
        Constructor<?> constructor = type.getDeclaredConstructor(types);
        try {
            return (Record) constructor.newInstance(args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }
}
