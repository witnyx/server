package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.dossier.ComponentRef;
import com.witnyx.cloud.dossier.DeployRecord;
import com.witnyx.cloud.dossier.FindingRecord;
import com.witnyx.cloud.dossier.TenantHistory;
import com.witnyx.cloud.dossier.TenantHistoryReader;
import com.witnyx.cloud.dossier.UploadGapRecord;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link EvidenceFixtures} writes real evidence (plan C5A, amendment A20): {@link TenantHistoryReader}, the dossier's
 * own reader, reads its deploys, upload gaps and findings back, and the findings projection holds each finding.
 */
class EvidenceFixturesTest extends DatabaseTest {

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    FindingStore findings;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    TenantHistoryReader reader;

    @Autowired
    MutableClock clock;

    private EvidenceFixtures fixtures;

    @BeforeEach
    void setUp() {
        clock.set(TEST_START);
        fixtures = new EvidenceFixtures(recorder, keys, evidence, findings, directory, scope);
    }

    @Test
    void deploysGapsAndFindingsReadBackAsTheServiceWroteThem() {
        UUID tenant = directory.createTenant("Fixtures " + UUID.randomUUID()).id();
        UUID service = directory.createService(tenant, "shop-api").id();
        String purl = "pkg:npm/fixture-" + UUID.randomUUID() + "@1.0.0";
        Instant failedAt = TEST_START.minus(Duration.ofHours(1));

        DeployReceipt first = fixtures.deploy(tenant, service, "production", null, purl);
        clock.set(TEST_START.plusSeconds(60));
        DeployReceipt second = fixtures.gap(tenant, service, "production", "timeout", failedAt, null, purl);
        Finding finding = fixtures.openFinding(tenant, service, "production", second.deployId(), 1,
                "GHSA-aaaa-bbbb-cccc", "CVE-2026-0001");
        Finding exploited = fixtures.openFinding(tenant, service, "production", first.deployId(), 1, true,
                List.of("CVE-2026-0002"));
        TenantHistory history = reader.read(tenant);

        assertThat(history.deploys()).extracting(DeployRecord::deploy)
                .containsExactly(first.deployId(), second.deployId());
        assertThat(history.deploys()).extracting(DeployRecord::environment).containsOnly("production");
        assertThat(history.uploadGaps()).singleElement().satisfies(gap -> {
            assertThat(gap.reason()).isEqualTo("timeout");
            assertThat(gap.failedAt()).isEqualTo(failedAt);
            assertThat(gap.entry().seq()).isEqualTo(second.evidenceSeq() - 1);
        });
        assertThat(history.findings()).extracting(FindingRecord::finding).containsExactly(finding.id(), exploited.id());
        FindingRecord read = history.findings().getFirst();
        assertThat(read.ids()).containsExactly("CVE-2026-0001", "GHSA-aaaa-bbbb-cccc");
        assertThat(read.component()).isEqualTo(new ComponentRef(second.deployId(), 1, purl));
        assertThat(read.opened().seq()).isEqualTo(finding.openedSeq());
        assertThat(read.serviceName()).isEqualTo("shop-api");
        assertThat(history.findings().getLast().exploitedAtOpen()).isTrue();
        assertThat(findings.find(tenant, finding.id())).contains(finding);
        assertThat(findings.find(tenant, exploited.id())).hasValueSatisfying(row -> {
            assertThat(row.exploitedSource()).isEqualTo("cisa-kev");
            assertThat(row.exploitedAsOf()).isEqualTo(row.openedAt());
        });
    }

    @Test
    void eachServiceUploadsWithOneKey() {
        UUID tenant = directory.createTenant("Fixtures " + UUID.randomUUID()).id();
        UUID service = directory.createService(tenant, "shop-api").id();

        fixtures.deploy(tenant, service, "production");
        fixtures.deploy(tenant, service, "staging");

        assertThat(fixtures.key(tenant, service).prefix()).isEqualTo(fixtures.key(tenant, service).prefix());
        assertThat(reader.read(tenant).deploys()).hasSize(2);
    }
}
