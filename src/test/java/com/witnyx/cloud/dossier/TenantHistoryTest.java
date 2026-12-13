package com.witnyx.cloud.dossier;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.json.CanonicalJson;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link TenantHistoryReader#of}: a tenant's history from hand-built entries. Each entry is written as
 * {@code EvidenceLog.append} writes it, and its subject is read back from that canonical text, so integers arrive as
 * {@link Long} and times as strings, exactly as the reader gets them from the database.
 */
class TenantHistoryTest {

    private static final long CHAIN = 7;
    private static final UUID TENANT = UUID.fromString("0b9f4c1e-3d2a-4e5f-8a7b-6c5d4e3f2a10");
    private static final TenantRef TENANT_REF = new TenantRef(TENANT, "Acme Widgets Ltd", CHAIN);
    private static final UUID SERVICE = UUID.fromString("5e7a1c3b-2d4f-4a6e-9b8c-7d6e5f4a3b21");
    private static final String ANA = "user:a1a1a1a1-0000-4000-8000-000000000001";
    private static final String BEN = "user:b2b2b2b2-0000-4000-8000-000000000002";
    private static final String ERASED = "user:e3e3e3e3-0000-4000-8000-000000000003";
    private static final Map<String, String> NAMES = Map.of(ANA, "Ana Lima", BEN, "Ben Okafor");
    private static final String PURL = "pkg:npm/left-pad@1.3.0";
    private static final String METADATA = "aa".repeat(32);
    private static final String SBOM = "bb".repeat(32);
    private static final String REPORT = "cc".repeat(32);
    private static final Instant T0 = Instant.parse("2026-11-10T08:00:00.100Z");
    private static final DateTimeFormatter MILLIS =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    /** At {@code hours} after {@link #T0}. */
    private static Instant at(int hours) {
        return T0.plus(Duration.ofHours(hours));
    }

    /** A map in this order that may hold null values, which {@code Map.of} refuses. */
    private static Map<String, Object> map(Object... keysAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }

    /** A tenant chain built by hand: each entry hashed and linked as {@code EvidenceLog.append} does it. */
    private static final class Chain {

        final List<EvidenceEntry> entries = new ArrayList<>();
        /** The package URLs that {@code deploy_components} would answer, by deploy and position. */
        final Map<String, String> purls = new LinkedHashMap<>();

        EvidenceEntry add(EvidenceType type, Instant recordedAt, String actor, Map<String, Object> subject,
                          List<ArtefactRef> artefacts) {
            long seq = entries.size() + 1;
            String prev = entries.isEmpty() ? EvidenceEntry.GENESIS_PREV : entries.getLast().hash();
            List<Map<String, Object>> refs = new ArrayList<>();
            for (ArtefactRef ref : artefacts) {
                refs.add(map("name", ref.name(), "sha256", ref.sha256()));
            }
            String canonical = CanonicalJson.canonicalize(map("v", 1, "chain", CHAIN, "tenant", TENANT.toString(),
                    "seq", seq, "type", type.wireName(), "recordedAt", MILLIS.format(recordedAt), "actor", actor,
                    "subject", subject, "artefacts", refs, "prev", prev));
            @SuppressWarnings("unchecked")
            Map<String, Object> readBack =
                    (Map<String, Object>) ((Map<?, ?>) CanonicalJson.parse(canonical)).get("subject");
            EvidenceEntry entry = new EvidenceEntry(CHAIN, TENANT.toString(), seq, type, recordedAt, actor, readBack,
                    artefacts, prev, Sha256.hex(canonical.getBytes(StandardCharsets.UTF_8)), canonical);
            entries.add(entry);
            return entry;
        }

        /** A {@code deploy} entry with exactly {@code DeployRecorder}'s subject keys; a report when given one. */
        EvidenceEntry deploy(Instant recordedAt, UUID deploy, String commit, String reportedAt, String report) {
            List<ArtefactRef> artefacts = new ArrayList<>();
            if (report != null) {
                artefacts.add(new ArtefactRef("report", report));
            }
            artefacts.add(new ArtefactRef("sbom", SBOM));
            artefacts.add(new ArtefactRef("metadata", METADATA));
            return add(EvidenceType.DEPLOY, recordedAt, "system", map(
                    "deploy", deploy.toString(),
                    "service", SERVICE.toString(),
                    "serviceName", "shop-api",
                    "environment", "production",
                    "event", "deploy",
                    "commit", commit,
                    "reportedAt", reportedAt,
                    "client", "witnyx 0.5.0",
                    "sbomFormat", "cyclonedx",
                    "sbomSpecVersion", "1.6",
                    "components", 3,
                    "componentsWithPurl", 2,
                    "apiKey", "wx_abcdefgh",
                    "uploadVersion", 1,
                    "gaps", 0), artefacts);
        }

        EvidenceEntry deploy(Instant recordedAt, UUID deploy) {
            return deploy(recordedAt, deploy, "4f2a9c1", null, null);
        }

        /** An {@code upload_gap_reported} entry with exactly {@code DeployRecorder}'s subject keys. */
        EvidenceEntry gap(Instant recordedAt, UUID reportingDeploy, String commit, String failedAt, String reason) {
            return add(EvidenceType.UPLOAD_GAP_REPORTED, recordedAt, "system", map(
                    "deploy", reportingDeploy.toString(),
                    "service", SERVICE.toString(),
                    "serviceName", "shop-api",
                    "environment", "production",
                    "event", "deploy",
                    "commit", commit,
                    "failedAt", failedAt,
                    "reason", reason,
                    "apiKey", "wx_abcdefgh"), List.of());
        }

        /** A {@code finding_opened} entry with exactly {@code Radar}'s subject keys. */
        EvidenceEntry opened(Instant recordedAt, UUID finding, UUID deploy, int component, boolean exploited,
                             String... ids) {
            return add(EvidenceType.FINDING_OPENED, recordedAt, "system", map(
                    "finding", finding.toString(),
                    "service", SERVICE.toString(),
                    "environment", "production",
                    "deploy", deploy.toString(),
                    "component", component,
                    "vulnerability", List.of(ids),
                    "idsCut", false,
                    "exploited", exploited,
                    "basis", List.of(map("source", "osv", "record", "GHSA-aaaa-bbbb-cccc", "systemSeq", 41))),
                    List.of());
        }

        /** An {@code alert_sent} entry with {@code AlertDispatcher}'s subject keys; {@code listed}: finding, reason. */
        EvidenceEntry alert(Instant recordedAt, UUID message, String recipient, String delivery, Object... listed) {
            List<Map<String, Object>> findings = new ArrayList<>();
            for (int i = 0; i < listed.length; i += 2) {
                findings.add(map("finding", listed[i].toString(), "reason", listed[i + 1]));
            }
            return add(EvidenceType.ALERT_SENT, recordedAt, "system", map(
                    "message", message.toString(),
                    "recipient", recipient,
                    "delivery", delivery,
                    "findings", findings), List.of());
        }

        /** An {@code alert_acknowledged} entry as {@code Acknowledgements} writes it: the person is the actor. */
        EvidenceEntry ack(Instant recordedAt, UUID finding, UUID message, String actor) {
            return add(EvidenceType.ALERT_ACKNOWLEDGED, recordedAt, actor,
                    map("finding", finding.toString(), "message", message.toString()), List.of());
        }

        /** A {@code fixed} or {@code removed} entry as {@code Remediation} writes it. */
        EvidenceEntry close(EvidenceType type, Instant recordedAt, UUID finding, UUID deploy) {
            return add(type, recordedAt, "system", map("finding", finding.toString(), "deploy", deploy.toString()),
                    List.of());
        }

        /** A {@code not_affected_recorded} entry as {@code Radar} writes it, with the deploy's report. */
        EvidenceEntry notAffected(Instant recordedAt, UUID finding, UUID deploy, int reportFinding) {
            return add(EvidenceType.NOT_AFFECTED_RECORDED, recordedAt, "system", map(
                    "finding", finding.toString(),
                    "deploy", deploy.toString(),
                    "reportFinding", reportFinding), List.of(new ArtefactRef("report", REPORT)));
        }

        TenantHistory history() {
            return TenantHistoryReader.of(TENANT_REF, entries, NAMES::get,
                    (deploy, position) -> purls.get(deploy + "/" + position));
        }
    }

    private static EntryRef ref(EvidenceEntry entry) {
        return new EntryRef(CHAIN, entry.seq(), entry.hash(), entry.recordedAt());
    }

    private static FindingRecord only(TenantHistory history) {
        assertThat(history.findings()).hasSize(1);
        return history.findings().getFirst();
    }

    @Test
    void readsEveryDeployWithItsArtefactsByName() {
        Chain chain = new Chain();
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        EvidenceEntry full = chain.deploy(at(0), first, "4f2a9c1e8b7d6a5f", "2026-11-10T07:59:58.987Z", REPORT);
        EvidenceEntry bare = chain.deploy(at(1), second, null, null, null);

        TenantHistory history = chain.history();

        assertThat(history.tenant()).isEqualTo(TENANT_REF);
        assertThat(history.deploys()).containsExactly(
                new DeployRecord(ref(full), first, SERVICE, "shop-api", "production", "deploy", "4f2a9c1e8b7d6a5f",
                        Instant.parse("2026-11-10T07:59:58.987Z"), METADATA, SBOM, REPORT, 3, 2),
                new DeployRecord(ref(bare), second, SERVICE, "shop-api", "production", "deploy", null, null,
                        METADATA, SBOM, null, 3, 2));
        assertThat(history.uploadGaps()).isEmpty();
        assertThat(history.findings()).isEmpty();
    }

    @Test
    void readsEveryUploadGapInSeqOrder() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        EvidenceEntry network = chain.gap(at(0), deploy, "0a1b2c3", "2026-11-09T22:04:10.500Z", "network");
        EvidenceEntry limited = chain.gap(at(0), deploy, null, "2026-11-09T23:00:00.000Z", "rate_limited");
        chain.deploy(at(0), deploy);

        TenantHistory history = chain.history();

        assertThat(history.uploadGaps()).containsExactly(
                new UploadGapRecord(ref(network), SERVICE, "production", "deploy", "0a1b2c3",
                        Instant.parse("2026-11-09T22:04:10.5Z"), "network"),
                new UploadGapRecord(ref(limited), SERVICE, "production", "deploy", null,
                        Instant.parse("2026-11-09T23:00:00Z"), "rate_limited"));
        assertThat(history.deploys()).hasSize(1);
    }

    @Test
    void opensAFindingFromItsEntryWithTheOpeningDeploysServiceNameAndPackageUrl() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.purls.put(deploy + "/2", PURL);
        EvidenceEntry opened = chain.opened(at(1), finding, deploy, 2, true, "CVE-2026-1234", "GHSA-aaaa-bbbb-cccc");

        FindingRecord record = only(chain.history());

        assertThat(record).isEqualTo(new FindingRecord(finding, SERVICE, "shop-api", "production",
                List.of("CVE-2026-1234", "GHSA-aaaa-bbbb-cccc"), false, new ComponentRef(deploy, 2, PURL),
                ref(opened), true, List.of(new BasisRef("osv", "GHSA-aaaa-bbbb-cccc", 41)), List.of(), List.of(),
                null, null, new ClockRecord(at(1), null, null, null, null, null, null), null));
    }

    @Test
    void readsIdsCutFromTheEntry() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        Map<String, Object> subject = new LinkedHashMap<>(
                chain.opened(at(1), UUID.randomUUID(), deploy, 0, false, "CVE-2026-1").subject());
        subject.put("finding", UUID.randomUUID().toString());
        subject.put("idsCut", true);
        chain.add(EvidenceType.FINDING_OPENED, at(2), "system", subject, List.of());

        TenantHistory history = chain.history();

        assertThat(history.findings()).extracting(FindingRecord::idsCut).containsExactly(false, true);
    }

    @Test
    void aComponentWithoutAPackageUrlHasNone() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.purls.put(deploy + "/2", PURL);
        chain.opened(at(1), UUID.randomUUID(), deploy, 5, false, "CVE-2026-1234");

        assertThat(only(chain.history()).component()).isEqualTo(new ComponentRef(deploy, 5, null));
    }

    @Test
    void listsFindingsInTheOrderTheyWereOpened() {
        Chain chain = new Chain();
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        UUID a = UUID.fromString("ffffffff-0000-4000-8000-000000000001");
        UUID b = UUID.fromString("00000000-0000-4000-8000-000000000002");
        UUID c = UUID.fromString("88888888-0000-4000-8000-000000000003");
        chain.deploy(at(0), first);
        chain.opened(at(1), a, first, 0, false, "CVE-2026-1");
        chain.deploy(at(2), second);
        chain.opened(at(3), b, second, 0, false, "CVE-2026-2");
        chain.opened(at(3), c, first, 1, false, "CVE-2026-3");

        TenantHistory history = chain.history();

        assertThat(history.findings()).extracting(FindingRecord::finding).containsExactly(a, b, c);
        assertThat(history.findings()).extracting(finding -> finding.component().deploy())
                .containsExactly(first, second, first);
    }

    @Test
    void readsANotAffectedDecisionWithItsReport() {
        Chain chain = new Chain();
        UUID opening = UUID.randomUUID();
        UUID later = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        chain.deploy(at(0), opening);
        chain.opened(at(1), finding, opening, 0, false, "CVE-2026-1234");
        chain.deploy(at(2), later, null, null, REPORT);
        EvidenceEntry decision = chain.notAffected(at(3), finding, later, 4);

        assertThat(only(chain.history()).notAffected())
                .containsExactly(new NotAffectedRecord(ref(decision), later, REPORT, 4));
    }

    @Test
    void anAlertListingTwoFindingsGivesEachItsOwnReason() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        UUID plain = UUID.randomUUID();
        UUID exploited = UUID.randomUUID();
        UUID message = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.opened(at(1), plain, deploy, 0, false, "CVE-2026-1");
        chain.opened(at(1), exploited, deploy, 1, true, "CVE-2026-2");
        EvidenceEntry alert = chain.alert(at(2), message, ANA, "accepted", exploited, "exploited", plain, "new");

        TenantHistory history = chain.history();

        assertThat(history.findings().get(0).alerts())
                .containsExactly(new AlertRecord(ref(alert), message, ANA, "Ana Lima", "new", "accepted"));
        assertThat(history.findings().get(1).alerts())
                .containsExactly(new AlertRecord(ref(alert), message, ANA, "Ana Lima", "exploited", "accepted"));
        assertThat(history.findings()).extracting(finding -> finding.clock().firstAcceptedAlert())
                .containsExactly(at(2), at(2));
    }

    @Test
    void refusedAndFailedDeliveriesAreListedButDoNotStartTheClock() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        UUID refusedMessage = UUID.randomUUID();
        UUID failedMessage = UUID.randomUUID();
        UUID acceptedMessage = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.opened(at(1), finding, deploy, 0, false, "CVE-2026-1234");
        EvidenceEntry refused = chain.alert(at(2), refusedMessage, BEN, "refused", finding, "new");
        EvidenceEntry failed = chain.alert(at(3), failedMessage, ANA, "failed", finding, "new");
        EvidenceEntry accepted = chain.alert(at(4), acceptedMessage, ANA, "accepted", finding, "new");

        FindingRecord record = only(chain.history());

        assertThat(record.alerts()).containsExactly(
                new AlertRecord(ref(refused), refusedMessage, BEN, "Ben Okafor", "new", "refused"),
                new AlertRecord(ref(failed), failedMessage, ANA, "Ana Lima", "new", "failed"),
                new AlertRecord(ref(accepted), acceptedMessage, ANA, "Ana Lima", "new", "accepted"));
        assertThat(record.clock().firstAcceptedAlert()).isEqualTo(at(4));
    }

    @Test
    void readsWhoAcknowledgedWithTheirName() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        UUID message = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.opened(at(1), finding, deploy, 0, false, "CVE-2026-1234");
        chain.alert(at(2), message, ANA, "accepted", finding, "new");
        EvidenceEntry ack = chain.ack(at(5), finding, message, ANA);

        FindingRecord record = only(chain.history());

        assertThat(record.acknowledged()).isEqualTo(new AckRecord(ref(ack), message, ANA, "Ana Lima"));
        assertThat(record.clock().acknowledged()).isEqualTo(at(5));
        assertThat(record.clock().timeToAcknowledge()).isEqualTo(Duration.ofHours(3));
    }

    @Test
    void anErasedPersonKeepsTheirActorAndHasNoName() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        UUID message = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.opened(at(1), finding, deploy, 0, false, "CVE-2026-1234");
        EvidenceEntry alert = chain.alert(at(2), message, ERASED, "accepted", finding, "new");
        EvidenceEntry ack = chain.ack(at(3), finding, message, ERASED);

        FindingRecord record = only(chain.history());

        assertThat(record.alerts())
                .containsExactly(new AlertRecord(ref(alert), message, ERASED, null, "new", "accepted"));
        assertThat(record.acknowledged()).isEqualTo(new AckRecord(ref(ack), message, ERASED, null));
    }

    @Test
    void aCloseTakesItsTimeFromTheClosingDeploysEntry() {
        Chain chain = new Chain();
        UUID opening = UUID.randomUUID();
        UUID closing = UUID.randomUUID();
        UUID fixedFinding = UUID.randomUUID();
        UUID removedFinding = UUID.randomUUID();
        chain.deploy(at(0), opening);
        chain.opened(at(1), fixedFinding, opening, 0, false, "CVE-2026-1");
        chain.opened(at(1), removedFinding, opening, 1, false, "CVE-2026-2");
        chain.alert(at(2), UUID.randomUUID(), ANA, "accepted", fixedFinding, "new");
        chain.deploy(at(30), closing);
        EvidenceEntry fixed = chain.close(EvidenceType.FIXED, at(31), fixedFinding, closing);
        EvidenceEntry removed = chain.close(EvidenceType.REMOVED, at(31), removedFinding, closing);

        TenantHistory history = chain.history();

        FindingRecord first = history.findings().get(0);
        assertThat(first.closed()).isEqualTo(new CloseRecord(ref(fixed), "fixed", closing, at(30)));
        assertThat(first.clock()).isEqualTo(new ClockRecord(at(1), at(2), null, at(30), null,
                Duration.ofHours(28), ClockRecord.FROM_ALERT));
        FindingRecord second = history.findings().get(1);
        assertThat(second.closed()).isEqualTo(new CloseRecord(ref(removed), "removed", closing, at(30)));
        assertThat(second.clock()).isEqualTo(new ClockRecord(at(1), null, null, at(30), null,
                Duration.ofHours(29), ClockRecord.FROM_OPENED));
    }

    /**
     * A {@code not_applicable} close is read as the others are, but it is not a fix: the clock keeps its time, and
     * measures no time to fix (issue #16).
     */
    @Test
    void aNotApplicableCloseIsReadAndMeasuresNoTimeToFix() {
        Chain chain = new Chain();
        UUID opening = UUID.randomUUID();
        UUID closing = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        chain.deploy(at(0), opening);
        chain.opened(at(1), finding, opening, 0, false, "CVE-2026-1");
        chain.alert(at(2), UUID.randomUUID(), ANA, "accepted", finding, "new");
        chain.deploy(at(30), closing);
        EvidenceEntry notApplicable = chain.close(EvidenceType.NOT_APPLICABLE, at(31), finding, closing);

        FindingRecord record = chain.history().findings().getFirst();

        assertThat(record.closed()).isEqualTo(new CloseRecord(ref(notApplicable), "not_applicable", closing, at(30)));
        assertThat(record.clock()).isEqualTo(new ClockRecord(at(1), at(2), null, at(30), null, null, null));
    }

    @Test
    void keepsTheFirstAcknowledgementAndTheFirstClose() {
        Chain chain = new Chain();
        UUID opening = UUID.randomUUID();
        UUID closing = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        UUID message = UUID.randomUUID();
        chain.deploy(at(0), opening);
        chain.opened(at(1), finding, opening, 0, false, "CVE-2026-1234");
        EvidenceEntry ack = chain.ack(at(2), finding, message, ANA);
        chain.ack(at(3), finding, message, BEN);
        chain.deploy(at(4), closing);
        EvidenceEntry fixed = chain.close(EvidenceType.FIXED, at(5), finding, closing);
        chain.close(EvidenceType.REMOVED, at(6), finding, UUID.randomUUID());

        FindingRecord record = only(chain.history());

        assertThat(record.acknowledged()).isEqualTo(new AckRecord(ref(ack), message, ANA, "Ana Lima"));
        assertThat(record.closed()).isEqualTo(new CloseRecord(ref(fixed), "fixed", closing, at(4)));
    }

    @Test
    void refusesACloseWhoseDeployIsNotInTheChain() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.opened(at(1), finding, deploy, 0, false, "CVE-2026-1234");
        chain.close(EvidenceType.FIXED, at(2), finding, UUID.randomUUID());

        assertThatThrownBy(chain::history)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("closing deploy not in the chain");
    }

    @Test
    void refusesACloseWhoseDeployEntryComesLater() {
        Chain chain = new Chain();
        UUID opening = UUID.randomUUID();
        UUID closing = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        chain.deploy(at(0), opening);
        chain.opened(at(1), finding, opening, 0, false, "CVE-2026-1234");
        chain.close(EvidenceType.FIXED, at(2), finding, closing);
        chain.deploy(at(3), closing);

        assertThatThrownBy(chain::history)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("closing deploy not in the chain");
    }

    @Test
    void refusesAFindingWhoseOpeningDeployIsNotInTheChain() {
        Chain chain = new Chain();
        chain.deploy(at(0), UUID.randomUUID());
        chain.opened(at(1), UUID.randomUUID(), UUID.randomUUID(), 0, false, "CVE-2026-1234");

        assertThatThrownBy(chain::history)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("opening deploy not in the chain");
    }

    @Test
    void skipsEntryTypesItDoesNotRead() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        UUID finding = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.add(EvidenceType.SOURCE_SNAPSHOT, at(1), "system", map("source", "osv", "finding", finding.toString()),
                List.of());
        chain.opened(at(2), finding, deploy, 0, false, "CVE-2026-1234");
        chain.add(EvidenceType.SOURCE_UNAVAILABLE, at(3), "system", map("source", "nvd"), List.of());
        EvidenceEntry export = chain.add(EvidenceType.EXPORT, at(4), "system",
                map("export", UUID.randomUUID().toString(), "scope", "vulnerability", "finding", finding.toString(),
                        "deploy", UUID.randomUUID().toString()), List.of());

        TenantHistory history = chain.history();

        assertThat(history.deploys()).hasSize(1);
        assertThat(history.uploadGaps()).isEmpty();
        FindingRecord record = only(history);
        assertThat(record.closed()).isNull();
        assertThat(record.alerts()).isEmpty();
        assertThat(history.chain()).isEqualTo(new ChainRef(CHAIN, 5, export.hash()));
    }

    @Test
    void skipsEventsForAFindingTheChainNeverOpened() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        UUID known = UUID.randomUUID();
        UUID unknown = UUID.randomUUID();
        UUID message = UUID.randomUUID();
        chain.deploy(at(0), deploy);
        chain.opened(at(1), known, deploy, 0, false, "CVE-2026-1234");
        chain.notAffected(at(2), unknown, deploy, 0);
        EvidenceEntry alert = chain.alert(at(3), message, ANA, "accepted", unknown, "exploited", known, "new");
        chain.ack(at(4), unknown, message, ANA);
        chain.close(EvidenceType.FIXED, at(5), unknown, UUID.randomUUID());
        chain.close(EvidenceType.REMOVED, at(5), unknown, deploy);

        FindingRecord record = only(chain.history());

        assertThat(record.finding()).isEqualTo(known);
        assertThat(record.notAffected()).isEmpty();
        assertThat(record.alerts())
                .containsExactly(new AlertRecord(ref(alert), message, ANA, "Ana Lima", "new", "accepted"));
        assertThat(record.acknowledged()).isNull();
        assertThat(record.closed()).isNull();
    }

    @Test
    void theChainIsReadUpToItsLastEntry() {
        Chain chain = new Chain();
        UUID deploy = UUID.randomUUID();
        chain.gap(at(0), deploy, null, "2026-11-09T23:00:00.000Z", "timeout");
        EvidenceEntry last = chain.deploy(at(0), deploy);

        assertThat(chain.history().chain()).isEqualTo(new ChainRef(CHAIN, 2, last.hash()));
    }

    @Test
    void anEmptyChainHasNoHead() {
        TenantHistory history = new Chain().history();

        assertThat(history).isEqualTo(new TenantHistory(TENANT_REF, new ChainRef(CHAIN, 0, null), List.of(),
                List.of(), List.of()));
    }

    @Test
    void refusesEntriesThatAreNotTheTenantChainFromSeqOne() {
        Chain chain = new Chain();
        chain.deploy(at(0), UUID.randomUUID());
        chain.deploy(at(1), UUID.randomUUID());
        chain.deploy(at(2), UUID.randomUUID());
        List<EvidenceEntry> fromTwo = chain.entries.subList(1, 3);
        List<EvidenceEntry> withAGap = List.of(chain.entries.get(0), chain.entries.get(2));
        TenantRef otherChain = new TenantRef(TENANT, "Acme Widgets Ltd", CHAIN + 1);

        for (List<EvidenceEntry> entries : List.of(fromTwo, withAGap)) {
            assertThatThrownBy(() -> TenantHistoryReader.of(TENANT_REF, entries, NAMES::get, (d, p) -> null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("entries must be the tenant chain from seq 1, in seq order");
        }
        assertThatThrownBy(() -> TenantHistoryReader.of(otherChain, chain.entries, NAMES::get, (d, p) -> null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("entries must be the tenant chain from seq 1, in seq order");
    }

    @Test
    void anEntryThatDoesNotReadAsItsTypeIsRefusedByChainAndSeqOnly() {
        Chain chain = new Chain();
        chain.deploy(at(0), UUID.randomUUID());
        Map<String, Object> subject = new LinkedHashMap<>(chain.entries.getFirst().subject());
        subject.put("deploy", "not a deploy: Acme secret");
        chain.add(EvidenceType.DEPLOY, at(1), "system", subject, chain.entries.getFirst().artefacts());

        assertThatThrownBy(chain::history)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("evidence entry 7/2 does not read as a deploy entry");
    }

    @Test
    void aDeployWithABadReportedAtIsRefusedByChainAndSeqWithTheCauseKept() {
        Chain chain = new Chain();
        chain.deploy(at(0), UUID.randomUUID(), "4f2a9c1", "Acme secret time", null);

        assertThatThrownBy(chain::history)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("evidence entry 7/1 does not read as a deploy entry")
                .hasMessageNotContaining("Acme")
                .hasRootCauseInstanceOf(DateTimeException.class);
    }

    @Test
    void aDeployWithAWrongJsonTypeIsRefusedByChainAndSeqWithTheCauseKept() {
        Chain chain = new Chain();
        chain.deploy(at(0), UUID.randomUUID());
        Map<String, Object> subject = new LinkedHashMap<>(chain.entries.getFirst().subject());
        subject.put("components", "Acme secret count");
        chain.add(EvidenceType.DEPLOY, at(1), "system", subject, chain.entries.getFirst().artefacts());

        assertThatThrownBy(chain::history)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("evidence entry 7/2 does not read as a deploy entry")
                .hasMessageNotContaining("Acme")
                .hasRootCauseInstanceOf(ClassCastException.class);
    }
}
