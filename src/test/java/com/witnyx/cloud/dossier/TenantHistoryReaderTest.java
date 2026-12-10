package com.witnyx.cloud.dossier;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.SbomIntake;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.radar.ComponentKey;
import com.witnyx.cloud.radar.DeployComponent;
import com.witnyx.cloud.radar.ProductionDeploys;
import com.witnyx.cloud.tenant.Identity;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

/**
 * {@link TenantHistoryReader#read} against the database: a deploy recorded through the real {@link DeployRecorder},
 * plan C3's entries appended as their writers append them, names from {@code identities} and package URLs from
 * {@code deploy_components}. Each test has a tenant of its own, in the environment {@code history}.
 */
class TenantHistoryReaderTest extends DatabaseTest {

    private static final Instant T0 = Instant.parse("2026-11-16T10:00:00.123Z");
    private static final String COMMIT = "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39";
    private static final byte[] REPORT = "{\"stored\":\"as sent\"}".getBytes(StandardCharsets.UTF_8);
    /** The metadata of a deploy without commit, CI time or gaps. */
    private static final String PLAIN_DEPLOY = "{\"uploadVersion\":1,\"environment\":\"history\",\"event\":\"deploy\"}";

    @Autowired
    TenantHistoryReader reader;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    ApiKeys keys;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ProductionDeploys deploys;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    @BeforeEach
    void setClock() {
        clock.set(T0);
    }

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

    private static String purl() {
        return "pkg:npm/history-reader-" + UUID.randomUUID() + "@1.2.3";
    }

    /** A CycloneDX 1.6 SBOM with one library per entry; a null entry is a library without a package URL. */
    private static byte[] sbom(String... purls) {
        StringBuilder components = new StringBuilder();
        for (int i = 0; i < purls.length; i++) {
            components.append(i == 0 ? "" : ",")
                    .append("{\"type\":\"library\",\"name\":\"component-").append(i)
                    .append("\",\"version\":\"1.2.3\"")
                    .append(purls[i] == null ? "" : ",\"purl\":\"" + purls[i] + "\"")
                    .append("}");
        }
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"components\":[" + components + "]}").getBytes(StandardCharsets.UTF_8);
    }

    private static EntryRef ref(EvidenceEntry entry) {
        return new EntryRef(entry.chainId(), entry.seq(), entry.hash(), entry.recordedAt());
    }

    private static EntryRef ref(long chain, DeployReceipt receipt) {
        return new EntryRef(chain, receipt.evidenceSeq(), receipt.evidenceHash(), receipt.receivedAt());
    }

    /** A new tenant with the service {@code shop-api} and an upload key for it. */
    private final class Tenant {

        final TenantInfo info = directory.createTenant("History " + UUID.randomUUID());
        final UUID id = info.id();
        final UUID service = directory.createService(id, "shop-api").id();
        final ApiKeyPrincipal key;

        Tenant() {
            NewApiKey created = keys.create(id, service);
            key = new ApiKeyPrincipal(created.id(), created.prefix(), id, service);
        }

        long chain() {
            return info.evidenceChainId();
        }

        TenantRef ref() {
            return new TenantRef(id, info.name(), chain());
        }

        /** Appends to the tenant's chain in its scope, as the writers do. */
        private EvidenceEntry append(EvidenceType type, Map<String, Object> subject, List<ArtefactRef> artefacts,
                                     String actor) {
            return scope.call(id, () -> evidence.append(chain(), type, subject, artefacts, actor));
        }

        DeployReceipt upload(String metadata, byte[] sbom, byte[] report) {
            byte[] bytes = metadata.getBytes(StandardCharsets.UTF_8);
            return recorder.record(key, UploadMetadata.parse(bytes), bytes, SbomIntake.read(sbom), sbom, report);
        }

        DeployReceipt deploy(String... purls) {
            return upload(PLAIN_DEPLOY, sbom(purls), null);
        }

        /** {@code finding_opened} as {@code Radar} appends it. */
        EvidenceEntry opened(UUID finding, UUID deploy, int component, boolean exploited, String... ids) {
            return append(EvidenceType.FINDING_OPENED, map(
                    "finding", finding.toString(),
                    "service", service.toString(),
                    "environment", "history",
                    "deploy", deploy.toString(),
                    "component", component,
                    "vulnerability", List.of(ids),
                    "idsCut", false,
                    "exploited", exploited,
                    "basis", List.of(map("source", "osv", "record", "GHSA-hist-oryr-eadr", "systemSeq", 41L))),
                    List.of(), "system");
        }

        /** {@code not_affected_recorded} as {@code Radar} appends it, with the deploy's report. */
        EvidenceEntry notAffected(UUID finding, DeployReceipt deploy, int reportFinding) {
            return append(EvidenceType.NOT_AFFECTED_RECORDED, map(
                    "finding", finding.toString(),
                    "deploy", deploy.deployId().toString(),
                    "reportFinding", reportFinding),
                    List.of(new ArtefactRef("report", deploy.reportSha256())), "system");
        }

        /** {@code alert_sent} as {@code AlertDispatcher} appends it; {@code listed} holds pairs of finding, reason. */
        EvidenceEntry alert(UUID message, String recipient, String delivery, Object... listed) {
            List<Map<String, Object>> findings = new ArrayList<>();
            for (int i = 0; i < listed.length; i += 2) {
                findings.add(map("finding", listed[i].toString(), "reason", listed[i + 1]));
            }
            return append(EvidenceType.ALERT_SENT, map(
                    "message", message.toString(),
                    "recipient", recipient,
                    "delivery", delivery,
                    "findings", findings), List.of(), "system");
        }

        /** {@code alert_acknowledged} as {@code Acknowledgements} appends it: the person is the actor. */
        EvidenceEntry ack(UUID finding, UUID message, String actor) {
            return append(EvidenceType.ALERT_ACKNOWLEDGED,
                    map("finding", finding.toString(), "message", message.toString()), List.of(), actor);
        }

        /** {@code fixed} as {@code Remediation} appends it. */
        EvidenceEntry fixed(UUID finding, UUID deploy) {
            return append(EvidenceType.FIXED,
                    map("finding", finding.toString(), "deploy", deploy.toString()), List.of(), "system");
        }
    }

    @Test
    void readsTheRealDeployEntriesAndTheEventsOfAFinding() {
        Tenant tenant = new Tenant();
        String purl = purl();
        String metadata = """
                {"uploadVersion": 1, "environment": "history", "event": "deploy", "commit": "%s",
                 "reportedAt": "2026-11-16T09:59:58.987654321Z", "client": {"name": "witnyx", "version": "0.5.0"},
                 "gaps": [{"failedAt": "2026-11-15T22:04:10.5Z", "environment": "history", "event": "release",
                           "commit": "0a1b2c3", "reason": "network"}]}""".formatted(COMMIT);
        DeployReceipt first = tenant.upload(metadata, sbom(null, purl), REPORT);
        String ana = identities.create(tenant.id, "Ana Lima", "ana@example.com");
        UUID finding = UUID.randomUUID();
        UUID withoutPurl = UUID.randomUUID();
        UUID message = UUID.randomUUID();
        clock.set(at(1));
        EvidenceEntry opened =
                tenant.opened(finding, first.deployId(), 1, true, "CVE-2026-31337", "GHSA-hist-oryr-eadr");
        EvidenceEntry openedWithoutPurl = tenant.opened(withoutPurl, first.deployId(), 0, false, "CVE-2026-31338");
        EvidenceEntry decision = tenant.notAffected(withoutPurl, first, 3);
        clock.set(at(2));
        EvidenceEntry alert = tenant.alert(message, ana, "accepted", finding, "exploited", withoutPurl, "new");
        clock.set(at(3));
        EvidenceEntry ack = tenant.ack(finding, message, ana);
        clock.set(at(5));
        DeployReceipt second = tenant.deploy(purl());
        clock.set(at(6));
        EvidenceEntry fixed = tenant.fixed(finding, second.deployId());
        long chain = tenant.chain();
        EvidenceEntry gap = scope.call(tenant.id, () -> evidence.entries(chain, 1, 1)).getFirst();

        TenantHistory history = reader.read(tenant.id);

        assertThat(history.tenant()).isEqualTo(tenant.ref());
        assertThat(history.chain()).isEqualTo(new ChainRef(chain, fixed.seq(), fixed.hash()));
        assertThat(history.uploadGaps()).containsExactly(new UploadGapRecord(ref(gap), tenant.service, "history",
                "release", "0a1b2c3", Instant.parse("2026-11-15T22:04:10.500Z"), "network"));
        assertThat(history.deploys()).containsExactly(
                new DeployRecord(ref(chain, first), first.deployId(), tenant.service, "shop-api", "history",
                        "deploy", COMMIT, Instant.parse("2026-11-16T09:59:58.987Z"),
                        Sha256.hex(metadata.getBytes(StandardCharsets.UTF_8)), first.sbomSha256(), Sha256.hex(REPORT),
                        2, 1),
                new DeployRecord(ref(chain, second), second.deployId(), tenant.service, "shop-api", "history",
                        "deploy", null, null,
                        Sha256.hex(PLAIN_DEPLOY.getBytes(StandardCharsets.UTF_8)), second.sbomSha256(), null, 1, 1));
        assertThat(history.findings()).containsExactly(
                new FindingRecord(finding, tenant.service, "shop-api", "history",
                        List.of("CVE-2026-31337", "GHSA-hist-oryr-eadr"), false,
                        new ComponentRef(first.deployId(), 1, purl), ref(opened), true,
                        List.of(new BasisRef("osv", "GHSA-hist-oryr-eadr", 41)), List.of(),
                        List.of(new AlertRecord(ref(alert), message, ana, "Ana Lima", "exploited", "accepted")),
                        new AckRecord(ref(ack), message, ana, "Ana Lima"),
                        new CloseRecord(ref(fixed), "fixed", second.deployId(), at(5)),
                        new ClockRecord(at(1), at(2), at(3), at(5), Duration.ofHours(1), Duration.ofHours(3),
                                ClockRecord.FROM_ALERT),
                        null),
                new FindingRecord(withoutPurl, tenant.service, "shop-api", "history", List.of("CVE-2026-31338"),
                        false, new ComponentRef(first.deployId(), 0, null), ref(openedWithoutPurl), false,
                        List.of(new BasisRef("osv", "GHSA-hist-oryr-eadr", 41)),
                        List.of(new NotAffectedRecord(ref(decision), first.deployId(), Sha256.hex(REPORT), 3)),
                        List.of(new AlertRecord(ref(alert), message, ana, "Ana Lima", "new", "accepted")),
                        null, null,
                        new ClockRecord(at(1), at(2), null, null, null, null, null),
                        null));
    }

    @Test
    void anErasedPersonKeepsTheirActorAndLosesTheirName() {
        Tenant tenant = new Tenant();
        DeployReceipt deploy = tenant.deploy(purl());
        String ana = identities.create(tenant.id, "Ana Lima", "ana@example.com");
        String ben = identities.create(tenant.id, "Ben Okafor", "ben@example.com");
        UUID finding = UUID.randomUUID();
        UUID toAna = UUID.randomUUID();
        tenant.opened(finding, deploy.deployId(), 0, false, "CVE-2026-31339");
        tenant.alert(toAna, ana, "accepted", finding, "new");
        tenant.alert(UUID.randomUUID(), ben, "refused", finding, "new");
        tenant.ack(finding, toAna, ana);
        assertThat(identities.erase(tenant.id, ana)).isTrue();

        FindingRecord record = reader.read(tenant.id).findings().getFirst();

        assertThat(record.alerts()).extracting(AlertRecord::recipient, AlertRecord::recipientName)
                .containsExactly(tuple(ana, null), tuple(ben, "Ben Okafor"));
        assertThat(record.acknowledged().actor()).isEqualTo(ana);
        assertThat(record.acknowledged().name()).isNull();
    }

    @Test
    void readsTheFindingsPackageUrlsInOneQueryAndEachPersonOnce() {
        Tenant tenant = new Tenant();
        String first = purl();
        String second = purl();
        DeployReceipt deploy = tenant.deploy(first, second);
        String ana = identities.create(tenant.id, "Ana Lima", "ana@example.com");
        String gone = identities.create(tenant.id, "Gone Person", "gone@example.com");
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        UUID message = UUID.randomUUID();
        tenant.opened(a, deploy.deployId(), 0, false, "CVE-2026-31340");
        tenant.opened(b, deploy.deployId(), 1, false, "CVE-2026-31341");
        tenant.alert(message, ana, "accepted", a, "new", b, "new");
        tenant.alert(UUID.randomUUID(), gone, "failed", a, "new", b, "new");
        tenant.alert(UUID.randomUUID(), gone, "failed", a, "new");
        tenant.ack(a, message, ana);
        tenant.ack(b, message, ana);
        identities.erase(tenant.id, gone);
        AtomicInteger componentReads = new AtomicInteger();
        List<String> resolved = new ArrayList<>();
        ProductionDeploys countingDeploys = new ProductionDeploys(jdbc, scope) {
            @Override
            public Map<ComponentKey, String> purls(UUID tenantId, Collection<ComponentKey> components) {
                componentReads.incrementAndGet();
                return super.purls(tenantId, components);
            }
        };
        IdentityDirectory countingIdentities = new IdentityDirectory(jdbc, scope, clock) {
            @Override
            public Optional<Identity> resolve(UUID tenantId, String actor) {
                resolved.add(actor);
                return super.resolve(tenantId, actor);
            }
        };

        TenantHistory history = new TenantHistoryReader(evidence, directory, countingIdentities, countingDeploys,
                scope).read(tenant.id);

        assertThat(history.findings()).extracting(finding -> finding.component().purl()).containsExactly(first, second);
        assertThat(history.findings().getFirst().alerts()).extracting(AlertRecord::recipientName)
                .containsExactly("Ana Lima", null, null);
        assertThat(componentReads).hasValue(1);
        assertThat(resolved).containsExactly(ana, gone);
    }

    @Test
    void loadsOnlyThePackageUrlsTheFindingsNeedNotEachOpeningDeploysWholeList() {
        Tenant tenant = new Tenant();
        String[] urls = new String[40];
        for (int i = 0; i < urls.length; i++) {
            urls[i] = purl();
        }
        DeployReceipt big = tenant.deploy(urls);
        clock.set(at(1));
        DeployReceipt other = tenant.deploy(purl(), purl(), purl());
        tenant.opened(UUID.randomUUID(), big.deployId(), 3, false, "CVE-2026-31350");
        tenant.opened(UUID.randomUUID(), big.deployId(), 17, false, "CVE-2026-31351");
        tenant.opened(UUID.randomUUID(), other.deployId(), 1, false, "CVE-2026-31352");
        AtomicInteger rowsLoaded = new AtomicInteger();
        ProductionDeploys counting = new ProductionDeploys(jdbc, scope) {
            @Override
            public List<DeployComponent> components(UUID tenantId, UUID deployId) {
                List<DeployComponent> all = super.components(tenantId, deployId);
                rowsLoaded.addAndGet(all.size());
                return all;
            }
        };

        TenantHistory history = new TenantHistoryReader(evidence, directory, identities, counting, scope)
                .read(tenant.id);

        assertThat(history.findings()).extracting(finding -> finding.component().purl())
                .containsExactly(urls[3], urls[17], scope.call(tenant.id, () -> deploys.components(tenant.id,
                        other.deployId())).get(1).purl());
        assertThat(rowsLoaded).as("no deploy's whole package URL list is loaded").hasValue(0);
    }

    @Test
    void readsTheChainInPagesUpToItsHead() {
        Tenant tenant = new Tenant();
        TenantHistoryReader smallPages = new TenantHistoryReader(evidence, directory, identities, deploys, scope, 2);
        DeployReceipt first = tenant.upload("""
                {"uploadVersion": 1, "environment": "history", "event": "deploy", "gaps": [
                  {"failedAt":"2026-11-15T20:00:00Z","environment":"history","event":"deploy","reason":"network"},
                  {"failedAt":"2026-11-15T21:00:00Z","environment":"history","event":"deploy","reason":"timeout"},
                  {"failedAt":"2026-11-15T22:00:00Z","environment":"history","event":"deploy","reason":"other"}]}
                """, sbom(purl()), null);

        TenantHistory twoFullPages = smallPages.read(tenant.id);
        clock.set(at(1));
        DeployReceipt second = tenant.deploy(purl());
        TenantHistory threePages = smallPages.read(tenant.id);

        assertThat(twoFullPages.chain()).isEqualTo(new ChainRef(tenant.chain(), 4, first.evidenceHash()));
        assertThat(twoFullPages.uploadGaps()).extracting(UploadGapRecord::reason)
                .containsExactly("network", "timeout", "other");
        assertThat(twoFullPages.deploys()).extracting(DeployRecord::deploy).containsExactly(first.deployId());
        assertThat(threePages.chain()).isEqualTo(new ChainRef(tenant.chain(), 5, second.evidenceHash()));
        assertThat(threePages.uploadGaps()).isEqualTo(twoFullPages.uploadGaps());
        assertThat(threePages.deploys()).extracting(DeployRecord::deploy)
                .containsExactly(first.deployId(), second.deployId());
        assertThat(reader.read(tenant.id)).isEqualTo(threePages);
    }

    @Test
    void ignoresEntriesAppendedAfterTheHeadItRead() {
        Tenant tenant = new Tenant();
        DeployReceipt deploy = tenant.deploy(purl());
        Map<String, Object> gap = map("deploy", deploy.deployId().toString(), "service", tenant.service.toString(),
                "serviceName", "shop-api", "environment", "history", "event", "deploy", "commit", null,
                "failedAt", "2026-11-16T09:00:00.000Z", "reason", "network", "apiKey", tenant.key.prefix());
        EvidenceLog appendsAfterTheHead = new EvidenceLog(jdbc, clock) {
            @Override
            public Optional<EvidenceEntry> head(long chainId) {
                Optional<EvidenceEntry> head = super.head(chainId);
                evidence.append(chainId, EvidenceType.UPLOAD_GAP_REPORTED, gap, List.of(), "system");
                return head;
            }
        };
        TenantHistoryReader racing = new TenantHistoryReader(appendsAfterTheHead, directory, identities, deploys,
                scope);

        TenantHistory history = racing.read(tenant.id);

        assertThat(history.chain())
                .isEqualTo(new ChainRef(tenant.chain(), deploy.evidenceSeq(), deploy.evidenceHash()));
        assertThat(history.uploadGaps()).isEmpty();
        assertThat(scope.call(tenant.id, () -> evidence.head(tenant.chain())).orElseThrow().seq())
                .isEqualTo(deploy.evidenceSeq() + 1);
        assertThat(reader.read(tenant.id).uploadGaps()).hasSize(1);
    }

    @Test
    void refusesAHistoryOverTheLimitBeforeReadingAnyEntry() {
        Tenant tenant = new Tenant();
        tenant.deploy(purl());
        clock.set(at(1));
        tenant.deploy(purl());
        clock.set(at(2));
        tenant.deploy(purl());
        AtomicInteger pagesRead = new AtomicInteger();
        EvidenceLog counting = new EvidenceLog(jdbc, clock) {
            @Override
            public List<EvidenceEntry> entries(long chainId, long fromSeq, int limit) {
                pagesRead.incrementAndGet();
                return super.entries(chainId, fromSeq, limit);
            }
        };
        TenantHistoryReader limited = new TenantHistoryReader(counting, directory, identities, deploys, scope,
                TenantHistoryReader.PAGE_SIZE, 2);

        assertThatThrownBy(() -> limited.read(tenant.id))
                .isInstanceOfSatisfying(HistoryTooLargeException.class, e -> {
                    assertThat(e.tenant()).isEqualTo(tenant.id);
                    assertThat(e.entries()).isEqualTo(3);
                    assertThat(e.limit()).isEqualTo(2);
                    assertThat(e.getMessage()).doesNotContain(tenant.info.name());
                });
        assertThatThrownBy(() -> limited.readWithoutNames(tenant.id)).isInstanceOf(HistoryTooLargeException.class);
        assertThat(pagesRead).as("no page was read").hasValue(0);
    }

    @Test
    void readsAHistoryOfExactlyTheLimit() {
        Tenant tenant = new Tenant();
        tenant.deploy(purl());
        clock.set(at(1));
        tenant.deploy(purl());
        clock.set(at(2));
        tenant.deploy(purl());
        TenantHistoryReader atTheLimit = new TenantHistoryReader(evidence, directory, identities, deploys, scope,
                TenantHistoryReader.PAGE_SIZE, 3);

        assertThat(atTheLimit.read(tenant.id).deploys()).hasSize(3);
        assertThat(atTheLimit.readWithoutNames(tenant.id).deploys()).hasSize(3);
    }

    @Test
    void aTenantWithoutEntriesHasAnEmptyHistory() {
        Tenant tenant = new Tenant();

        assertThat(reader.read(tenant.id)).isEqualTo(new TenantHistory(tenant.ref(),
                new ChainRef(tenant.chain(), 0, null), List.of(), List.of(), List.of()));
    }

    @Test
    void refusesAnUnknownTenant() {
        assertThatThrownBy(() -> reader.read(UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
    }
}
