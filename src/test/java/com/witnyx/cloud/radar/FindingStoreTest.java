package com.witnyx.cloud.radar;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The {@code findings} table through {@link FindingStore}, as the application role (plan C3, ruling 4). Deploys are
 * recorded through {@link DeployRecorder} with SBOMs without components, in an environment no ledger setting names.
 */
class FindingStoreTest extends DatabaseTest {

    private static final String ENVIRONMENT = "radar-findings";
    private static final Instant OPENED = Instant.parse("2026-11-16T08:55:00.123Z");
    private static final Instant EXPLOITED = Instant.parse("2021-12-10T00:00:00Z");
    private static final Instant ACKNOWLEDGED = Instant.parse("2026-11-16T09:30:00.456Z");
    private static final Instant CLOSED = Instant.parse("2026-11-17T10:00:00.789Z");

    @Autowired
    FindingStore store;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantScope scope;

    /** A tenant with two services and two recorded deploys of the first. */
    private final class Tenant {
        final UUID id = directory.createTenant("Finding store " + UUID.randomUUID()).id();
        final UUID service = directory.createService(id, "shop-api").id();
        final UUID otherService = directory.createService(id, "billing").id();
        final UUID deploy;
        final UUID laterDeploy;

        Tenant() {
            NewApiKey key = keys.create(id, service);
            ApiKeyPrincipal principal = new ApiKeyPrincipal(key.id(), key.prefix(), id, service);
            deploy = deploy(principal);
            laterDeploy = deploy(principal);
        }

        /** An open finding of the first service, opened from the first deploy with that seq. */
        Finding open(long openedSeq) {
            return open(service, ENVIRONMENT, openedSeq);
        }

        Finding open(UUID serviceId, String environment, long openedSeq) {
            return new Finding(UUID.randomUUID(), id, serviceId, environment, "npm:finding-store-" + UUID.randomUUID(),
                    List.of("CVE-2097-000000000000001", "GHSA-aaaa-bbbb-cccc"), deploy, 2, openedSeq, OPENED,
                    null, null, null, null, null, null, null, null, null, null, null);
        }
    }

    private UUID deploy(ApiKeyPrincipal key) {
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
        byte[] metadata = ("{\"uploadVersion\": 1, \"environment\": \"" + ENVIRONMENT + "\", \"event\": \"deploy\"}")
                .getBytes(StandardCharsets.UTF_8);
        return recorder.record(key, UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, null).deployId();
    }

    private static String actor() {
        return "user:" + UUID.randomUUID();
    }

    @Test
    void everyColumnComesBackAsInserted() {
        Tenant tenant = new Tenant();
        Finding open = tenant.open(3);
        String actor = actor();
        Finding closed = new Finding(UUID.randomUUID(), tenant.id, tenant.service, ENVIRONMENT, "npm:@scope/name",
                List.of("CVE-2097-000000000000002"), tenant.deploy, 0, 4, OPENED, EXPLOITED, "enisa-kev",
                tenant.laterDeploy, 5L, 6L, actor, ACKNOWLEDGED, "removed", tenant.laterDeploy, 7L, CLOSED);

        store.insert(open);
        store.insert(closed);

        assertThat(store.find(tenant.id, open.id())).contains(open);
        assertThat(store.find(tenant.id, closed.id())).contains(closed);
        assertThat(open.open()).isTrue();
        assertThat(closed.open()).isFalse();
    }

    @Test
    void openListsTheOpenFindingsInTheOrderTheyOpened() {
        Tenant tenant = new Tenant();
        Finding third = tenant.open(30);
        Finding first = tenant.open(10);
        Finding second = tenant.open(20);
        Finding otherService = tenant.open(tenant.otherService, ENVIRONMENT, 15);
        Finding otherEnvironment = tenant.open(tenant.service, "radar-findings-eu", 25);
        Finding closed = tenant.open(5);
        for (Finding finding : List.of(third, first, second, otherService, otherEnvironment, closed)) {
            store.insert(finding);
        }
        store.close(tenant.id, closed.id(), "fixed", tenant.laterDeploy, 40, CLOSED);

        assertThat(store.open(tenant.id)).extracting(Finding::id)
                .containsExactly(first.id(), otherService.id(), second.id(), otherEnvironment.id(), third.id());
        assertThat(store.open(tenant.id, tenant.service, ENVIRONMENT)).extracting(Finding::id)
                .containsExactly(first.id(), second.id(), third.id());
        assertThat(store.open(tenant.id, tenant.otherService, ENVIRONMENT)).containsExactly(otherService);
        assertThat(store.open(tenant.id, tenant.service, "staging")).isEmpty();
    }

    @Test
    void eachLaterEventFillsItsOwnColumns() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open(3);
        store.insert(finding);
        String actor = actor();

        store.markExploited(tenant.id, finding.id(), EXPLOITED, "cisa-kev");
        store.markNotAffected(tenant.id, finding.id(), tenant.deploy, 4);
        // a later instant than milliseconds is cut, as every stored time is
        store.markAcknowledged(tenant.id, finding.id(), 5, actor, ACKNOWLEDGED.plusNanos(999));
        store.close(tenant.id, finding.id(), "fixed", tenant.laterDeploy, 6, CLOSED);

        assertThat(store.find(tenant.id, finding.id())).contains(new Finding(finding.id(), tenant.id, tenant.service,
                ENVIRONMENT, finding.packageKey(), finding.ids(), tenant.deploy, 2, 3, OPENED, EXPLOITED, "cisa-kev",
                tenant.deploy, 4L, 5L, actor, ACKNOWLEDGED, "fixed", tenant.laterDeploy, 6L, CLOSED));
        assertThat(store.open(tenant.id)).isEmpty();
    }

    @Test
    void theNotAffectedMarkMovesOnlyToALaterEntry() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open(3);
        store.insert(finding);

        store.markNotAffected(tenant.id, finding.id(), tenant.deploy, 5);
        store.markNotAffected(tenant.id, finding.id(), tenant.laterDeploy, 9);
        store.markNotAffected(tenant.id, finding.id(), tenant.laterDeploy, 9);

        assertThatThrownBy(() -> store.markNotAffected(tenant.id, finding.id(), tenant.deploy, 7))
                .rootCause()
                .hasMessageContaining("UPDATE on findings refused: the not-affected mark moves only to a later entry");
        assertThat(store.find(tenant.id, finding.id())).get()
                .extracting(Finding::notAffectedDeploy, Finding::notAffectedSeq)
                .containsExactly(tenant.laterDeploy, 9L);
    }

    @Test
    void aColumnThatIsSetNeverChanges() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open(3);
        store.insert(finding);
        store.markExploited(tenant.id, finding.id(), EXPLOITED, "cisa-kev");
        store.markAcknowledged(tenant.id, finding.id(), 4, actor(), ACKNOWLEDGED);
        store.close(tenant.id, finding.id(), "removed", tenant.laterDeploy, 5, CLOSED);
        String refused = "UPDATE on findings refused: a column that is set never changes";

        assertThatThrownBy(() -> store.markExploited(tenant.id, finding.id(), EXPLOITED, "enisa-kev"))
                .rootCause().hasMessageContaining(refused);
        assertThatThrownBy(() -> store.markAcknowledged(tenant.id, finding.id(), 4, actor(), ACKNOWLEDGED))
                .rootCause().hasMessageContaining(refused);
        assertThatThrownBy(() -> store.close(tenant.id, finding.id(), "fixed", tenant.laterDeploy, 5, CLOSED))
                .rootCause().hasMessageContaining(refused);
        assertThat(store.find(tenant.id, finding.id())).get()
                .extracting(Finding::exploitedSource, Finding::closedAs)
                .containsExactly("cisa-kev", "removed");
    }

    @Test
    void anUnknownFindingIsNotFoundAndNotChanged() {
        Tenant tenant = new Tenant();
        UUID unknown = UUID.randomUUID();

        assertThat(store.find(tenant.id, unknown)).isEmpty();
        assertThat(store.lock(tenant.id, unknown)).isEmpty();
        assertThatThrownBy(() -> store.markExploited(tenant.id, unknown, EXPLOITED, "cisa-kev"))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown finding");
        assertThatThrownBy(() -> store.markNotAffected(tenant.id, unknown, tenant.deploy, 4))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown finding");
        assertThatThrownBy(() -> store.markAcknowledged(tenant.id, unknown, 4, actor(), ACKNOWLEDGED))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown finding");
        assertThatThrownBy(() -> store.close(tenant.id, unknown, "fixed", tenant.deploy, 4, CLOSED))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown finding");
    }

    @Test
    void anotherTenantsFindingIsInvisible() {
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        Finding finding = theirs.open(3);
        store.insert(finding);

        assertThat(store.find(mine.id, finding.id())).isEmpty();
        assertThat(store.lock(mine.id, finding.id())).isEmpty();
        assertThat(store.open(mine.id)).isEmpty();
        assertThat(store.open(mine.id, theirs.service, ENVIRONMENT)).isEmpty();
        assertThatThrownBy(() -> store.markExploited(mine.id, finding.id(), EXPLOITED, "cisa-kev"))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown finding");
        assertThat(store.find(theirs.id, finding.id())).contains(finding);
    }

    @Test
    void lockHoldsTheRowUntilTheTransactionEnds() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open(3);
        store.insert(finding);
        String probe = "SELECT id FROM findings WHERE id = ? FOR UPDATE NOWAIT";

        scope.run(tenant.id, () -> {
            assertThat(store.lock(tenant.id, finding.id())).contains(finding);
            // another connection, as the owner, which row-level security does not bind
            assertThatThrownBy(() -> ownerJdbc().sql(probe).param(finding.id()).query(UUID.class).single())
                    .rootCause()
                    .isInstanceOf(SQLException.class)
                    .extracting(cause -> ((SQLException) cause).getSQLState())
                    .isEqualTo("55P03");
        });

        assertThat(ownerJdbc().sql(probe).param(finding.id()).query(UUID.class).single()).isEqualTo(finding.id());
    }

    /**
     * The lock is {@code FOR NO KEY UPDATE}: the foreign-key check of an {@code alert_deliveries} insert takes
     * {@code FOR KEY SHARE} on the finding, which that lock does not block. With {@code FOR UPDATE} an alert email
     * that the server accepted, and the acknowledgement that holds the lock, could deadlock and lose the
     * {@code alert_sent} entry.
     */
    @Test
    void lockDoesNotBlockADeliveryRowForTheSameFinding() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open(3);
        store.insert(finding);
        // one statement, so that the short lock timeout covers the insert on the connection that runs it
        String insert = """
                DO $$ BEGIN
                    PERFORM set_config('lock_timeout', '2s', true);
                    INSERT INTO alert_deliveries
                        (tenant_id, message_id, finding_id, recipient, reason, delivery, alert_seq, attempted_at)
                    VALUES ('%s', '%s', '%s', 'user:%s', 'new', 'accepted', 5, now());
                END $$""".formatted(tenant.id, UUID.randomUUID(), finding.id(), UUID.randomUUID());
        String probe = "SELECT id FROM findings WHERE id = ? FOR UPDATE NOWAIT";

        scope.run(tenant.id, () -> {
            assertThat(store.lock(tenant.id, finding.id())).contains(finding);
            ownerJdbc().sql(insert).update();
            // the lock is still held: two acknowledgements take turns
            assertThatThrownBy(() -> ownerJdbc().sql(probe).param(finding.id()).query(UUID.class).single())
                    .rootCause()
                    .isInstanceOf(SQLException.class)
                    .extracting(cause -> ((SQLException) cause).getSQLState())
                    .isEqualTo("55P03");
        });

        assertThat(ownerJdbc().sql("SELECT count(*) FROM alert_deliveries WHERE finding_id = ?")
                .param(finding.id()).query(Long.class).single()).isOne();
    }

    @Test
    void toStringLeavesOutThePackageKey() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open(3);

        assertThat(finding.toString())
                .contains(finding.id().toString(), "CVE-2097-000000000000001")
                .doesNotContain(finding.packageKey(), "finding-store-", "npm:");
    }
}
