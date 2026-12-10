package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.dossier.AckRecord;
import com.witnyx.cloud.dossier.AlertRecord;
import com.witnyx.cloud.dossier.ChainRef;
import com.witnyx.cloud.dossier.FindingRecord;
import com.witnyx.cloud.dossier.HistoryTooLargeException;
import com.witnyx.cloud.dossier.TenantHistory;
import com.witnyx.cloud.dossier.TenantHistoryReader;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.radar.ProductionDeploys;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

/**
 * {@link HistoryCache} (plan C5A, ruling 13 and amendment A11) over a reader that counts how often it reads a chain,
 * against real evidence: a history is kept while its chain's head stays, holds no people's names, is read by one call
 * at a time, and at most a set number of tenants are kept.
 */
class HistoryCacheTest extends DatabaseTest {

    private static final String PURL = "pkg:npm/history-cache-test@1.0.0";

    @Autowired
    EvidenceLog evidence;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    ProductionDeploys deploys;

    @Autowired
    TenantScope scope;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    @Autowired
    FindingStore findings;

    @Autowired
    TenantHistoryReader namedReader;

    @Autowired
    MutableClock clock;

    private EvidenceFixtures fixtures;
    private CountingReader reader;

    @BeforeEach
    void setUp() {
        clock.set(TEST_START);
        fixtures = new EvidenceFixtures(recorder, keys, evidence, findings, directory, scope);
        reader = new CountingReader();
    }

    @Test
    void aSecondCallAtTheSameHeadGivesTheKeptHistoryWithoutReadingTheChain() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS);
        UUID tenant = tenantWithADeploy();

        TenantHistory first = cache.history(tenant);
        TenantHistory second = cache.history(tenant);

        assertThat(second).isSameAs(first);
        assertThat(reader.reads).hasValue(1);
        assertThat(first.deploys()).hasSize(1);
    }

    @Test
    void anAppendedEntryMakesTheNextCallReadTheChainAgain() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS);
        UUID tenant = tenantWithADeploy();
        TenantHistory before = cache.history(tenant);
        UUID service = before.deploys().getFirst().service();

        DeployReceipt appended = fixtures.deploy(tenant, service, "staging", PURL);
        TenantHistory after = cache.history(tenant);

        assertThat(reader.reads).hasValue(2);
        assertThat(after.chain()).isEqualTo(new ChainRef(before.chain().chain(), appended.evidenceSeq(),
                appended.evidenceHash()));
        assertThat(after.deploys()).hasSize(2);
        assertThat(cache.history(tenant)).isSameAs(after);
        assertThat(reader.reads).hasValue(2);
    }

    @Test
    void aTenantWithoutEntriesIsKeptToo() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS);
        TenantInfo tenant = directory.createTenant("History cache " + UUID.randomUUID());

        TenantHistory history = cache.history(tenant.id());
        cache.history(tenant.id());

        assertThat(history.chain()).isEqualTo(new ChainRef(tenant.evidenceChainId(), 0, null));
        assertThat(reader.reads).hasValue(1);
    }

    /** Amendment A11: the kept history names people by their actors only; the dossier's own read names them. */
    @Test
    void theKeptHistoryHoldsActorsButNoNames() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS);
        UUID tenant = directory.createTenant("History cache " + UUID.randomUUID()).id();
        UUID service = directory.createService(tenant, "shop-api").id();
        String ana = identities.create(tenant, "Ana Lima", "ana-" + UUID.randomUUID() + "@example.com");
        DeployReceipt deploy = fixtures.deploy(tenant, service, "production", PURL);
        Finding finding = fixtures.openFinding(tenant, service, "production", deploy.deployId(), 0, "CVE-2026-4001");
        FindingEvidence events = new FindingEvidence(evidence, directory, scope);
        UUID message = events.alert(tenant, ana, "accepted", "new", finding.id());
        events.acknowledged(tenant, finding.id(), message, ana);

        FindingRecord kept = cache.history(tenant).findings().getFirst();
        FindingRecord named = namedReader.read(tenant).findings().getFirst();

        assertThat(kept.alerts()).extracting(AlertRecord::recipient, AlertRecord::recipientName)
                .containsExactly(tuple(ana, null));
        assertThat(kept.acknowledged()).extracting(AckRecord::actor, AckRecord::name).containsExactly(ana, null);
        assertThat(named.alerts().getFirst().recipientName()).isEqualTo("Ana Lima");
        assertThat(named.acknowledged().name()).isEqualTo("Ana Lima");
    }

    /**
     * Two calls for one tenant at once: the second finds the first reading the chain, waits for it (its thread
     * parks) and gets the same history. The chain is read once.
     */
    @Test
    void twoCallsForOneTenantAtOnceReadItsChainOnce() throws Exception {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS);
        UUID tenant = tenantWithADeploy();
        reader.hold();

        CompletableFuture<TenantHistory> first = CompletableFuture.supplyAsync(() -> cache.history(tenant));
        assertThat(reader.entered.await(30, TimeUnit.SECONDS)).as("the first call started reading").isTrue();
        AtomicReference<TenantHistory> secondResult = new AtomicReference<>();
        Thread second = new Thread(() -> secondResult.set(cache.history(tenant)));
        second.start();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (second.getState() != Thread.State.WAITING) {
            assertThat(second.isAlive()).as("the second call ended while the first was reading").isTrue();
            assertThat(System.nanoTime()).as("the second call never waited").isLessThan(deadline);
            Thread.onSpinWait();
        }
        reader.release.countDown();
        TenantHistory history = first.get(30, TimeUnit.SECONDS);
        second.join(TimeUnit.SECONDS.toMillis(30));

        assertThat(second.isAlive()).isFalse();
        assertThat(secondResult.get()).isSameAs(history);
        assertThat(reader.reads).hasValue(1);
    }

    @Test
    void theTenantUsedLeastRecentlyIsDroppedBeyondTheLimit() {
        HistoryCache cache = cache(2);
        UUID a = tenantWithADeploy();
        UUID b = tenantWithADeploy();
        UUID c = tenantWithADeploy();

        cache.history(a);
        cache.history(b);
        cache.history(a);
        cache.history(c);
        assertThat(reader.reads).as("a is kept, b was used least recently").hasValue(3);
        cache.history(a);
        cache.history(c);
        assertThat(reader.reads).hasValue(3);
        cache.history(b);
        assertThat(reader.reads).as("b was dropped").hasValue(4);
    }

    /** Plan M9d, scan F1: the entries kept in all stay within the limit, the tenants used least recently first out. */
    @Test
    void theTenantsUsedLeastRecentlyAreDroppedUntilTheEntriesFitTheTotal() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS, 3);
        UUID a = tenantWithDeploys(2);
        UUID b = tenantWithDeploys(1);
        UUID c = tenantWithDeploys(1);

        cache.history(a);
        cache.history(b);
        assertThat(reader.reads).hasValue(2);
        cache.history(c);
        assertThat(reader.reads).as("a, 2 entries, was used least recently: 4 entries do not fit 3").hasValue(3);
        cache.history(b);
        cache.history(c);
        assertThat(reader.reads).as("b and c are kept, 2 entries").hasValue(3);
        cache.history(a);
        assertThat(reader.reads).as("a was dropped, and brings b out: 4 entries do not fit 3").hasValue(4);
        cache.history(c);
        assertThat(reader.reads).as("c, used after b, stays").hasValue(4);
        cache.history(b);
        assertThat(reader.reads).hasValue(5);
    }

    @Test
    void aUseRefreshesATenantsPlaceInTheOrderOfEviction() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS, 3);
        UUID a = tenantWithDeploys(2);
        UUID b = tenantWithDeploys(1);
        UUID c = tenantWithDeploys(1);

        cache.history(a);
        cache.history(b);
        cache.history(a);
        cache.history(c);
        assertThat(reader.reads).hasValue(3);
        cache.history(a);
        cache.history(c);
        assertThat(reader.reads).as("b was used least recently and went; a and c, 3 entries, stay").hasValue(3);
        cache.history(b);
        assertThat(reader.reads).hasValue(4);
    }

    @Test
    void aHistoryThatGrewIsWeighedAgainAndMakesRoomByDroppingOthers() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS, 3);
        UUID a = tenantWithDeploys(1);
        UUID b = tenantWithDeploys(1);
        cache.history(a);
        cache.history(b);
        UUID service = cache.history(a).deploys().getFirst().service();
        fixtures.deploy(a, service, "staging", PURL);
        fixtures.deploy(a, service, "staging", PURL);

        assertThat(cache.history(a).deploys()).hasSize(3);
        assertThat(reader.reads).as("a was read again at its new head").hasValue(3);
        cache.history(a);
        assertThat(reader.reads).as("a's 3 entries are kept").hasValue(3);
        cache.history(b);
        assertThat(reader.reads).as("b, used least recently, went to make room for a's 3 entries").hasValue(4);
    }

    @Test
    void aHistoryOverTheReadersLimitIsRefusedAndNeverKept() {
        LimitProperties strictLimits = new LimitProperties(20, 20, 1, 5_000, 10_000, 1_000, 100, 5, 50, 5, 2);
        AtomicInteger strictReads = new AtomicInteger();
        TenantHistoryReader strict = new TenantHistoryReader(evidence, directory, identities, deploys, scope,
                strictLimits) {
            @Override
            public TenantHistory readWithoutNames(UUID tenant) {
                strictReads.incrementAndGet();
                return super.readWithoutNames(tenant);
            }
        };
        HistoryCache cache = new HistoryCache(strict, directory, evidence, scope, strictLimits);
        UUID big = tenantWithDeploys(3);
        UUID small = tenantWithDeploys(2);

        assertThatThrownBy(() -> cache.history(big)).isInstanceOf(HistoryTooLargeException.class);
        assertThat(strictReads).as("the refusal is a read").hasValue(1);
        assertThatThrownBy(() -> cache.history(big)).isInstanceOf(HistoryTooLargeException.class);
        assertThat(strictReads).as("a refused read is not kept: the second call reads again").hasValue(2);
        assertThat(cache.history(small)).isSameAs(cache.history(small));
        assertThat(strictReads).as("the small one is read once and kept").hasValue(3);
    }

    @Test
    void aReadThatFailsIsNotKept() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS);
        UUID tenant = tenantWithADeploy();
        reader.failNext();

        assertThatThrownBy(() -> cache.history(tenant)).isInstanceOf(IllegalStateException.class)
                .hasMessage("the test's reader failed");
        TenantHistory history = cache.history(tenant);

        assertThat(reader.reads).hasValue(2);
        assertThat(history.deploys()).hasSize(1);
    }

    /** The 64-tenant cap drops a tenant, and its entries leave the total with it. */
    @Test
    void theWeightOfATenantThatTheTenantCapDropsIsReleased() {
        HistoryCache cache = cache(2, 3);
        UUID a = tenantWithDeploys(1);
        UUID b = tenantWithDeploys(1);
        UUID c = tenantWithDeploys(1);
        UUID d = tenantWithDeploys(1);

        cache.history(a);
        cache.history(b);
        cache.history(c);
        cache.history(d);
        assertThat(reader.reads).hasValue(4);
        cache.history(c);
        cache.history(d);

        assertThat(reader.reads).as("a and b went by the cap of 2 tenants and left the total; c and d, 2 of 3 "
                + "entries, are both kept").hasValue(4);
    }

    /** A history that grew is read again; when that read fails, the weight of its old history is gone. */
    @Test
    void theWeightIsReleasedWhenTheReReadOfAGrownHistoryFails() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS, 3);
        UUID a = tenantWithDeploys(2);
        UUID b = tenantWithDeploys(1);
        UUID c = tenantWithDeploys(2);
        cache.history(a);
        cache.history(b);
        UUID service = cache.history(a).deploys().getFirst().service();
        fixtures.deploy(a, service, "staging", PURL);
        reader.failNext();

        assertThatThrownBy(() -> cache.history(a)).isInstanceOf(IllegalStateException.class);
        assertThat(reader.reads).hasValue(3);
        cache.history(c);
        assertThat(reader.reads).hasValue(4);
        cache.history(b);

        assertThat(reader.reads).as("a's 2 entries left the total with its failed re-read: b and c, 3 entries, "
                + "are both kept").hasValue(4);
    }

    /**
     * A read that is still going has no weight yet, so another tenant's read that brings the total over the limit
     * does not drop it: its slot stays, and its own read is kept when it ends.
     */
    @Test
    void aReadStillGoingIsNotDroppedByAnotherTenantsRead() throws Exception {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS, 1);
        UUID slow = tenantWithDeploys(1);
        UUID other = tenantWithDeploys(2);
        reader.hold();

        CompletableFuture<TenantHistory> reading = CompletableFuture.supplyAsync(() -> cache.history(slow));
        assertThat(reader.entered.await(30, TimeUnit.SECONDS)).as("the slow read started").isTrue();
        cache.history(other);
        reader.release.countDown();
        TenantHistory history = reading.get(30, TimeUnit.SECONDS);

        assertThat(reader.reads).hasValue(2);
        assertThat(cache.history(slow)).as("the slow tenant's history was kept when its read ended").isSameAs(history);
        assertThat(reader.reads).hasValue(2);
    }

    @Test
    void anUnknownTenantIsRefusedWithoutReadingAChain() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS);

        assertThatThrownBy(() -> cache.history(UUID.randomUUID())).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
        assertThat(reader.reads).hasValue(0);
    }

    @Test
    void eachTenantHasItsOwnHistory() {
        HistoryCache cache = cache(HistoryCache.MAX_TENANTS);
        UUID a = tenantWithADeploy();
        UUID b = tenantWithADeploy();

        TenantHistory first = cache.history(a);
        TenantHistory second = cache.history(b);

        assertThat(first.tenant().id()).isEqualTo(a);
        assertThat(second.tenant().id()).isEqualTo(b);
        assertThat(first.deploys().getFirst().deploy()).isNotEqualTo(second.deploys().getFirst().deploy());
        assertThat(reader.reads).hasValue(2);
    }

    @Test
    void theLimitIsAtLeastOneTenant() {
        assertThatThrownBy(() -> cache(0)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("maxTenants must be 1 or more");
    }

    private HistoryCache cache(int maxTenants) {
        return new HistoryCache(reader, directory, evidence, scope, maxTenants);
    }

    /** A cache that keeps at most {@code maxEntries} entries in all. */
    private HistoryCache cache(int maxTenants, long maxEntries) {
        return new HistoryCache(reader, directory, evidence, scope, maxTenants, maxEntries);
    }

    /** A new tenant with one service and {@code deploys} deploys: as many entries on its chain. */
    private UUID tenantWithDeploys(int deploys) {
        UUID tenant = directory.createTenant("History cache " + UUID.randomUUID()).id();
        UUID service = directory.createService(tenant, "shop-api").id();
        for (int i = 0; i < deploys; i++) {
            fixtures.deploy(tenant, service, "production", PURL);
        }
        return tenant;
    }

    /** A new tenant with one service and one deploy. */
    private UUID tenantWithADeploy() {
        UUID tenant = directory.createTenant("History cache " + UUID.randomUUID()).id();
        UUID service = directory.createService(tenant, "shop-api").id();
        fixtures.deploy(tenant, service, "production", PURL);
        return tenant;
    }

    /** The dossier's reader, counting its reads without names; it can hold a read, or fail the next one. */
    private final class CountingReader extends TenantHistoryReader {

        final AtomicInteger reads = new AtomicInteger();
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        private volatile boolean holding;
        private volatile boolean failing;

        CountingReader() {
            super(evidence, directory, identities, deploys, scope);
        }

        /** The next read waits for {@link #release} after counting down {@link #entered}. */
        void hold() {
            holding = true;
        }

        void failNext() {
            failing = true;
        }

        @Override
        public TenantHistory readWithoutNames(UUID tenant) {
            reads.incrementAndGet();
            if (failing) {
                failing = false;
                throw new IllegalStateException("the test's reader failed");
            }
            if (holding) {
                holding = false;
                entered.countDown();
                try {
                    assertThat(release.await(30, TimeUnit.SECONDS)).as("released").isTrue();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("interrupted", e);
                }
            }
            return super.readWithoutNames(tenant);
        }
    }
}
