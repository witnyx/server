package com.witnyx.cloud.radar;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.SbomIntake;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

/**
 * What the radar reads of a tenant's deploys (plan C3, rulings 1 and 8): the latest {@code deploy} event per
 * service and environment by evidence seq, the events after a cursor, the components with a versioned package URL,
 * and one deploy's evidence seq. Deploys are recorded through {@link DeployRecorder}, as an upload records them.
 */
class ProductionDeploysTest extends DatabaseTest {

    private static final List<String> PRODUCTION = List.of("production", "eu-production");
    private static final byte[] SBOM = fixture("/sbom/cyclonedx-small.json");
    private static final byte[] REPORT = fixture("/sbom/cyclonedx-small-report.json");

    @Autowired
    ProductionDeploys deploys;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TenantScope scope;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    MutableClock clock;

    private static byte[] fixture(String path) {
        try (InputStream in = ProductionDeploysTest.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("no fixture " + path);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A tenant with an upload key for each service name given. */
    private final class Tenant {
        final UUID id = directory.createTenant("Radar deploys " + UUID.randomUUID()).id();
        private final List<ApiKeyPrincipal> principals = new ArrayList<>();

        Tenant(String... services) {
            for (String name : services) {
                UUID service = directory.createService(id, name).id();
                NewApiKey key = keys.create(id, service);
                principals.add(new ApiKeyPrincipal(key.id(), key.prefix(), id, service));
            }
        }

        UUID service(int index) {
            return principals.get(index).serviceId();
        }

        DeployReceipt upload(int service, String environment, String event, byte[] report) {
            byte[] metadata = ("{\"uploadVersion\":1,\"environment\":\"" + environment + "\",\"event\":\"" + event
                    + "\"}").getBytes(StandardCharsets.UTF_8);
            return recorder.record(principals.get(service), UploadMetadata.parse(metadata), metadata,
                    SbomIntake.read(SBOM), SBOM, report);
        }

        DeployReceipt deploy(int service, String environment) {
            return upload(service, environment, "deploy", null);
        }
    }

    @Test
    void latestIsTheDeployWithTheHighestSeqPerServiceAndEnvironmentOrderedByNameThenEnvironment() {
        Tenant tenant = new Tenant("shop-api", "billing");
        tenant.deploy(0, "production");
        tenant.deploy(1, "production");
        DeployReceipt shopEu = tenant.deploy(0, "eu-production");
        DeployReceipt billingFirst = tenant.deploy(1, "production");
        tenant.upload(1, "production", "release", null);
        tenant.deploy(0, "staging");
        DeployReceipt shopLatest = tenant.upload(0, "production", "deploy", REPORT);
        DeployReceipt billingLatest = tenant.deploy(1, "production");

        List<ProductionDeploy> latest = deploys.latest(tenant.id, PRODUCTION);

        assertThat(latest).extracting(ProductionDeploy::serviceName, ProductionDeploy::environment)
                .containsExactly(
                        tuple("billing", "production"),
                        tuple("shop-api", "eu-production"),
                        tuple("shop-api", "production"));
        assertThat(latest).extracting(ProductionDeploy::deployId)
                .containsExactly(billingLatest.deployId(), shopEu.deployId(), shopLatest.deployId());
        assertThat(billingLatest.evidenceSeq()).isGreaterThan(billingFirst.evidenceSeq());
        ProductionDeploy shop = latest.get(2);
        assertThat(shop).isEqualTo(new ProductionDeploy(shopLatest.deployId(), tenant.service(0), "shop-api",
                "production", shopLatest.evidenceSeq(), shopLatest.receivedAt(), Sha256.hex(REPORT)));
        assertThat(latest.get(0).reportSha256()).isNull();
    }

    @Test
    void aReleaseEventNeverCountsEvenWhenItIsTheNewestUpload() {
        Tenant tenant = new Tenant("shop-api");
        DeployReceipt deploy = tenant.deploy(0, "production");
        tenant.upload(0, "production", "release", null);

        assertThat(deploys.latest(tenant.id, PRODUCTION)).extracting(ProductionDeploy::deployId)
                .containsExactly(deploy.deployId());
    }

    @Test
    void theLatestDeployIsTheOneRecordedLastEvenWhenTheClockSteppedBack() {
        Tenant tenant = new Tenant("shop-api");
        clock.set(Instant.parse("2026-11-16T12:00:00Z"));
        tenant.deploy(0, "production");
        clock.set(Instant.parse("2026-11-16T11:00:00Z"));
        DeployReceipt later = tenant.deploy(0, "production");

        assertThat(deploys.latest(tenant.id, PRODUCTION)).extracting(ProductionDeploy::deployId)
                .containsExactly(later.deployId());
    }

    @Test
    void anEnvironmentOutsideTheListIsNotRead() {
        Tenant tenant = new Tenant("shop-api");
        tenant.deploy(0, "staging");
        DeployReceipt production = tenant.deploy(0, "production");

        assertThat(deploys.latest(tenant.id, List.of("production"))).extracting(ProductionDeploy::deployId)
                .containsExactly(production.deployId());
        assertThat(deploys.latest(tenant.id, List.of("staging"))).hasSize(1);
        assertThat(deploys.latest(tenant.id, List.of())).isEmpty();
        assertThat(deploys.after(tenant.id, 0, List.of(), 10)).isEmpty();
    }

    @Test
    void afterReturnsTheDeployEventsAboveTheSeqInEvidenceOrderUpToTheLimit() {
        Tenant tenant = new Tenant("shop-api", "billing");
        DeployReceipt first = tenant.deploy(0, "production");
        DeployReceipt second = tenant.deploy(1, "eu-production");
        tenant.upload(0, "production", "release", null);
        tenant.deploy(0, "staging");
        DeployReceipt third = tenant.deploy(0, "production");
        DeployReceipt fourth = tenant.upload(1, "production", "deploy", REPORT);

        assertThat(deploys.after(tenant.id, 0, PRODUCTION, 10)).extracting(ProductionDeploy::deployId)
                .containsExactly(first.deployId(), second.deployId(), third.deployId(), fourth.deployId());
        assertThat(deploys.after(tenant.id, 0, PRODUCTION, 3)).extracting(ProductionDeploy::deployId)
                .containsExactly(first.deployId(), second.deployId(), third.deployId());
        assertThat(deploys.after(tenant.id, second.evidenceSeq(), PRODUCTION, 10))
                .extracting(ProductionDeploy::deployId)
                .containsExactly(third.deployId(), fourth.deployId());
        assertThat(deploys.after(tenant.id, fourth.evidenceSeq(), PRODUCTION, 10)).isEmpty();
        ProductionDeploy last = deploys.after(tenant.id, third.evidenceSeq(), PRODUCTION, 10).getFirst();
        assertThat(last).isEqualTo(new ProductionDeploy(fourth.deployId(), tenant.service(1), "billing",
                "production", fourth.evidenceSeq(), fourth.receivedAt(), Sha256.hex(REPORT)));
    }

    @Test
    void theLimitMustBeOneToAThousand() {
        Tenant tenant = new Tenant("shop-api");

        assertThatThrownBy(() -> deploys.after(tenant.id, 0, PRODUCTION, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> deploys.after(tenant.id, 0, PRODUCTION, 1001))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(deploys.after(tenant.id, 0, PRODUCTION, 1000)).isEmpty();
        assertThat(deploys.after(tenant.id, 0, PRODUCTION, 1)).isEmpty();
    }

    @Test
    void componentsAreThoseWithAVersionedPackageUrlInPositionOrder() {
        Tenant tenant = new Tenant("shop-api");
        DeployReceipt deploy = tenant.deploy(0, "production");

        // The fixture SBOM has three components; the third, billing-rules, has no package URL.
        assertThat(deploys.components(tenant.id, deploy.deployId())).containsExactly(
                new DeployComponent(0, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
                new DeployComponent(1, "pkg:npm/lodash@4.17.20"));
    }

    @Test
    void purlsAreExactlyTheNamedComponentsOfTheTenantsOwnDeploys() {
        Tenant tenant = new Tenant("shop-api");
        Tenant other = new Tenant("shop-api");
        DeployReceipt deploy = tenant.deploy(0, "production");
        DeployReceipt theirs = other.deploy(0, "production");

        assertThat(deploys.purls(tenant.id, List.of(new ComponentKey(deploy.deployId(), 1),
                new ComponentKey(deploy.deployId(), 2), new ComponentKey(deploy.deployId(), 9),
                new ComponentKey(theirs.deployId(), 0), new ComponentKey(deploy.deployId(), 1))))
                .containsExactly(Map.entry(new ComponentKey(deploy.deployId(), 1), "pkg:npm/lodash@4.17.20"));
        assertThat(deploys.purls(tenant.id, List.of())).isEmpty();
    }

    /** More pairs than one group take: each group is asked on its own and the answers are joined. */
    @Test
    void purlsOfMoreThanOneGroupOfPairsAreAllFound() {
        Tenant tenant = new Tenant("shop-api", "shop-web");
        DeployReceipt first = tenant.deploy(0, "production");
        DeployReceipt second = tenant.deploy(1, "production");
        String log4j = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
        String lodash = "pkg:npm/lodash@4.17.20";
        ProductionDeploys small = new ProductionDeploys(jdbc, scope, 2);
        List<ComponentKey> pairs = List.of(new ComponentKey(first.deployId(), 0),
                new ComponentKey(first.deployId(), 9), new ComponentKey(first.deployId(), 1),
                new ComponentKey(second.deployId(), 8), new ComponentKey(second.deployId(), 0),
                new ComponentKey(second.deployId(), 1), new ComponentKey(first.deployId(), 0));

        assertThat(small.purls(tenant.id, pairs)).containsOnly(
                Map.entry(new ComponentKey(first.deployId(), 0), log4j),
                Map.entry(new ComponentKey(first.deployId(), 1), lodash),
                Map.entry(new ComponentKey(second.deployId(), 0), log4j),
                Map.entry(new ComponentKey(second.deployId(), 1), lodash));
        assertThat(small.purls(tenant.id, pairs)).isEqualTo(deploys.purls(tenant.id, pairs));
    }

    @Test
    void evidenceSeqIsTheSeqOfAnyEventOfTheTenantsOwnDeploys() {
        Tenant tenant = new Tenant("shop-api");
        Tenant other = new Tenant("shop-api");
        DeployReceipt deploy = tenant.deploy(0, "staging");
        DeployReceipt release = tenant.upload(0, "staging", "release", null);

        assertThat(deploys.evidenceSeq(tenant.id, deploy.deployId())).hasValue(deploy.evidenceSeq());
        assertThat(deploys.evidenceSeq(tenant.id, release.deployId())).hasValue(release.evidenceSeq());
        assertThat(deploys.evidenceSeq(other.id, deploy.deployId())).isEmpty();
        assertThat(deploys.evidenceSeq(tenant.id, UUID.randomUUID())).isEmpty();
    }

    @Test
    void anotherTenantsDeploysAreInvisible() {
        Tenant mine = new Tenant("shop-api");
        Tenant theirs = new Tenant("shop-api");
        mine.deploy(0, "production");
        DeployReceipt other = theirs.deploy(0, "production");

        assertThat(deploys.latest(mine.id, PRODUCTION)).extracting(ProductionDeploy::deployId)
                .doesNotContain(other.deployId()).hasSize(1);
        assertThat(deploys.after(mine.id, 0, PRODUCTION, 1000)).extracting(ProductionDeploy::deployId)
                .doesNotContain(other.deployId());
        assertThat(deploys.components(mine.id, other.deployId())).isEmpty();
        assertThat(deploys.latest(theirs.id, PRODUCTION)).extracting(ProductionDeploy::deployId)
                .containsExactly(other.deployId());
    }
}
