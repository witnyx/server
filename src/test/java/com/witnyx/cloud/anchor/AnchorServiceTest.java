package com.witnyx.cloud.anchor;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.tsp.TimeStampToken;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The anchor job against two in-JVM timestamp authorities (ruling 10) on the shared test clock. The database is
 * shared, so each test first anchors whatever earlier tests left pending, then works with chains it creates. Each
 * tenant chain is made, appended to and read in its tenant's scope, as row-level security requires (plan M9b, ruling
 * M9b-1); the job itself runs outside any scope, as in service.
 */
@ExtendWith(OutputCaptureExtension.class)
class AnchorServiceTest extends DatabaseTest {

    private static final Instant T0 = Instant.parse("2026-11-16T09:00:00Z");
    private static final Duration RETRY_DELAY = Duration.ofSeconds(20);
    private static final Duration FALLBACK_AFTER = Duration.ofHours(3);
    private static final Duration STALE_AFTER = Duration.ofHours(1);
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @Autowired
    JdbcClient jdbc;

    @Autowired
    EvidenceLog log;

    @Autowired
    ArtefactStore store;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    @Autowired
    TenantScope scope;

    private TestTimestampAuthority primaryAuthority;
    private TestTimestampAuthority fallbackAuthority;

    @BeforeEach
    void startWithNothingPending() {
        clock.set(T0);
        primaryAuthority = TestTimestampAuthority.start(clock);
        fallbackAuthority = TestTimestampAuthority.start(clock);
        service(primary()).anchorPending();
        sleeper.clear();
    }

    @AfterEach
    void stopAuthorities() {
        primaryAuthority.close();
        fallbackAuthority.close();
    }

    @Test
    void anchorsTheHeadOfEachChangedChain() {
        long first = chainWith(2);
        long second = chainWith(1);

        Anchor anchor = service(primary()).anchorPending().orElseThrow();

        assertThat(leafOf(anchor, first).seq()).isEqualTo(2);
        assertThat(leafOf(anchor, first).entryHash()).isEqualTo(in(first, () -> log.head(first)).orElseThrow().hash());
        assertThat(leafOf(anchor, second).seq()).isEqualTo(1);
        assertThat(leafOf(anchor, second).entryHash())
                .isEqualTo(in(second, () -> log.head(second)).orElseThrow().hash());
        assertThat(anchor.provider()).isEqualTo("primary-tsa");
        assertThat(anchor.createdAt()).isEqualTo(T0);
    }

    @Test
    void leavesAreOrderedByChainAndTheRootIsTheirTreeHash() {
        chainWith(1);
        chainWith(1);
        chainWith(1);

        Anchor anchor = service(primary()).anchorPending().orElseThrow();

        assertThat(anchor.leaves()).extracting(AnchorLeaf::chainId).isSorted().doesNotHaveDuplicates();
        for (int i = 0; i < anchor.leaves().size(); i++) {
            assertThat(anchor.leaves().get(i).index()).isEqualTo(i);
        }
        assertThat(anchor.treeSize()).isEqualTo(anchor.leaves().size());
        assertThat(anchor.root()).isEqualTo(Hex.of(MerkleTree.root(leafData(anchor))));
    }

    @Test
    void theStoredTokenTimestampsTheRoot() throws Exception {
        chainWith(1);

        Anchor anchor = service(primary()).anchorPending().orElseThrow();

        byte[] der = store.get(anchor.tokenSha256()).orElseThrow();
        assertThat(Sha256.hex(der)).isEqualTo(anchor.tokenSha256());
        TimeStampToken token = new TimeStampToken(new CMSSignedData(der));
        assertThat(token.getTimeStampInfo().getMessageImprintAlgOID()).isEqualTo(NISTObjectIdentifiers.id_sha256);
        assertThat(token.getTimeStampInfo().getMessageImprintDigest()).isEqualTo(Hex.parse(anchor.root()));
        token.validate(new JcaSimpleSignerInfoVerifierBuilder().build(primaryAuthority.certificate()));
    }

    @Test
    void genTimeComesFromTheToken() {
        chainWith(1);
        primaryAuthority.genTimeOffset(Duration.ofMinutes(-2));

        Anchor anchor = service(primary()).anchorPending().orElseThrow();

        assertThat(anchor.genTime()).isEqualTo(T0.minus(Duration.ofMinutes(2)));
        assertThat(anchor.createdAt()).isEqualTo(T0);
        assertThat(column(anchor, "gen_time", OffsetDateTime.class).toInstant()).isEqualTo(anchor.genTime());
    }

    @Test
    void everyLeafVerifiesAgainstTheRootWithTheStoredTreeSize() {
        List<Long> chains = List.of(chainWith(1), chainWith(3), chainWith(2));
        AnchorService service = service(primary());

        Anchor anchor = service.anchorPending().orElseThrow();

        int treeSize = column(anchor, "tree_size", Integer.class);
        assertThat(treeSize).isEqualTo(ownerJdbc().sql("SELECT count(*) FROM anchor_leaves WHERE anchor_id = ?")
                .param(anchor.id()).query(Integer.class).single());
        for (long chain : chains) {
            List<byte[]> proof = in(chain, () -> service.inclusionProof(anchor.id(), chain)).stream()
                    .map(Hex::parse).toList();
            byte[] head = Hex.parse(in(chain, () -> log.head(chain)).orElseThrow().hash());

            assertThat(MerkleTree.verifyInclusion(head, leafOf(anchor, chain).index(), treeSize, proof,
                    Hex.parse(anchor.root()))).isTrue();
        }
    }

    @Test
    void theAnchorRecordsWhetherItsProviderIsQualified() {
        chainWith(1);
        Anchor qualified = service(primary()).anchorPending().orElseThrow();
        chainWith(1);
        Anchor notQualified = service(configured(primaryAuthority, "free-tsa", false, null))
                .anchorPending().orElseThrow();

        assertThat(qualified.qualified()).isTrue();
        assertThat(column(qualified, "qualified", Boolean.class)).isTrue();
        assertThat(notQualified.qualified()).isFalse();
        assertThat(notQualified.provider()).isEqualTo("free-tsa");
        assertThat(column(notQualified, "qualified", Boolean.class)).isFalse();
    }

    @Test
    void anAnchorStoresTheTrustPemOfItsProvider() throws Exception {
        chainWith(1);
        byte[] bundle = TimestampConfigTest.pem(primaryAuthority.certificate());

        Anchor anchor = service(configured(primaryAuthority, "primary-tsa", true, bundle))
                .anchorPending().orElseThrow();

        assertThat(anchor.trustSha256()).isEqualTo(Sha256.hex(bundle));
        assertThat(store.get(anchor.trustSha256()).orElseThrow()).isEqualTo(bundle);
        assertThat(column(anchor, "trust_sha256", String.class)).isEqualTo(anchor.trustSha256());
    }

    @Test
    void anAnchorFromAProviderWithoutATrustPemHasNoBundle() {
        chainWith(1);

        Anchor anchor = service(primary()).anchorPending().orElseThrow();

        assertThat(anchor.trustSha256()).isNull();
        assertThat(column(anchor, "trust_sha256 IS NULL", Boolean.class)).isTrue();
    }

    @Test
    void aTrustPemChangedOnDiskAfterConfigurationDoesNotChangeWhatIsStored(@TempDir Path dir) throws Exception {
        chainWith(1);
        byte[] configuredBundle = TimestampConfigTest.pem(primaryAuthority.certificate());
        Path file = Files.write(dir.resolve("primary.pem"), configuredBundle);
        AnchorProperties properties = new AnchorProperties(true, "-", STALE_AFTER, FALLBACK_AFTER, 3, RETRY_DELAY,
                List.of(new AnchorProperties.Provider("primary-tsa", primaryAuthority.url(), true, "primary", file)));
        List<ConfiguredTimestampClient> clients = new TimestampConfig().timestampClients(properties, clock);
        Files.write(file, TimestampConfigTest.pem(fallbackAuthority.certificate()));

        Anchor anchor = new AnchorService(jdbc, store, clients, properties, clock, sleeper)
                .anchorPending().orElseThrow();

        assertThat(anchor.trustSha256()).isEqualTo(Sha256.hex(configuredBundle));
        assertThat(store.get(anchor.trustSha256()).orElseThrow()).isEqualTo(configuredBundle);
    }

    @Test
    void withNothingPendingThereIsNoAnchorAndNoRequest() {
        chainWith(1);
        AnchorService service = service(primary());
        service.anchorPending().orElseThrow();
        int requests = primaryAuthority.requestCount();

        assertThat(service.anchorPending()).isEmpty();
        assertThat(primaryAuthority.requestCount()).isEqualTo(requests);
    }

    @Test
    void newEntriesWaitForTheNextAnchor() {
        long chain = chainWith(1);
        long unchanged = chainWith(1);
        AnchorService service = service(primary());
        // The first anchor holds the leaves of two tenants' chains, which only the owner sees together.
        AnchorService everyLeaf = asOwner(primary());
        Anchor first = service.anchorPending().orElseThrow();
        append(chain);

        assertThat(everyLeaf.firstAnchorCovering(chain, 1)).contains(first);
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 2))).isEmpty();

        Anchor second = service.anchorPending().orElseThrow();

        assertThat(leafOf(second, chain).seq()).isEqualTo(2);
        assertThat(second.leaves()).noneMatch(leaf -> leaf.chainId() == unchanged);
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 2))).contains(second);
        assertThat(everyLeaf.firstAnchorCovering(chain, 1)).contains(first);
        assertThat(everyLeaf.firstAnchorCovering(unchanged, 1)).contains(first);
    }

    @Test
    void anEntryAppendedAfterSeveralAnchorsIsCoveredByTheFirstAnchorAtOrAfterIt() {
        long chain = chainWith(1);
        AnchorService service = service(primary());
        service.anchorPending().orElseThrow();
        append(chain);
        append(chain);
        Anchor third = service.anchorPending().orElseThrow();

        assertThat(leafOf(third, chain).seq()).isEqualTo(3);
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 2))).contains(third);
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 3))).contains(third);
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 4))).isEmpty();
    }

    @Test
    void whileThePrimaryIsDownForUnderThreeHoursNoFallbackIsAsked() {
        long chain = chainWith(1);
        clock.set(T0.plus(FALLBACK_AFTER).minusSeconds(1));
        primaryAuthority.failNext(3, 503);
        int primaryRequests = primaryAuthority.requestCount();
        AnchorService service = service(primary(), fallback());

        assertThat(service.anchorPending()).isEmpty();

        assertThat(primaryAuthority.requestCount()).isEqualTo(primaryRequests + 3);
        assertThat(fallbackAuthority.requestCount()).isZero();
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 1))).isEmpty();
    }

    @Test
    void onceThePendingEntryIsThreeHoursOldTheFallbackAnchorsItUnqualified() throws Exception {
        long chain = chainWith(1);
        clock.set(T0.plus(FALLBACK_AFTER));
        primaryAuthority.failNext(3, 503);
        byte[] primaryBundle = TimestampConfigTest.pem(primaryAuthority.certificate());
        byte[] fallbackBundle = TimestampConfigTest.pem(fallbackAuthority.certificate());

        Anchor anchor = service(configured(primaryAuthority, "primary-tsa", true, primaryBundle),
                configured(fallbackAuthority, "fallback-tsa", false, fallbackBundle))
                .anchorPending().orElseThrow();

        assertThat(anchor.provider()).isEqualTo("fallback-tsa");
        assertThat(anchor.trustSha256()).isEqualTo(Sha256.hex(fallbackBundle));
        assertThat(anchor.qualified()).isFalse();
        assertThat(column(anchor, "provider", String.class)).isEqualTo("fallback-tsa");
        assertThat(column(anchor, "qualified", Boolean.class)).isFalse();
        assertThat(leafOf(anchor, chain).seq()).isEqualTo(1);
        assertThat(fallbackAuthority.requestCount()).isEqualTo(1);
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
        new TimeStampToken(new CMSSignedData(store.get(anchor.tokenSha256()).orElseThrow()))
                .validate(new JcaSimpleSignerInfoVerifierBuilder().build(fallbackAuthority.certificate()));
    }

    @Test
    void thePrimaryIsRetriedBeforeAnyFallback() {
        chainWith(1);
        clock.set(T0.plus(Duration.ofHours(5)));
        primaryAuthority.failNext(2, 503);

        Anchor anchor = service(primary(), fallback()).anchorPending().orElseThrow();

        assertThat(anchor.provider()).isEqualTo("primary-tsa");
        assertThat(anchor.qualified()).isTrue();
        assertThat(fallbackAuthority.requestCount()).isZero();
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
    }

    /** One malformed provider response must not stop the retries or the fallback: any exception is a failed try. */
    @Test
    void anUncheckedExceptionFromTheClientCountsAsAFailedTryAndTheFallbackTakesOver(CapturedOutput output) {
        long chain = chainWith(1);
        clock.set(T0.plus(FALLBACK_AFTER));
        TimestampClient broken = new TimestampClient() {
            @Override
            public String name() {
                return "primary-tsa";
            }

            @Override
            public boolean qualified() {
                return true;
            }

            @Override
            public TimestampResult timestamp(byte[] sha256Digest) {
                throw new IllegalStateException("secret provider detail");
            }
        };

        Anchor anchor = service(new ConfiguredTimestampClient(broken, null), fallback()).anchorPending().orElseThrow();

        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
        assertThat(anchor.provider()).isEqualTo("fallback-tsa");
        assertThat(anchor.qualified()).isFalse();
        assertThat(leafOf(anchor, chain).seq()).isEqualTo(1);
        assertThat(fallbackAuthority.requestCount()).isEqualTo(1);
        assertThat(output.getAll()).contains("IllegalStateException").doesNotContain("secret provider detail");
    }

    @Test
    void fallbacksAreTriedInOrder() {
        try (TestTimestampAuthority secondAuthority = TestTimestampAuthority.start(clock)) {
            chainWith(1);
            clock.set(T0.plus(FALLBACK_AFTER));
            primaryAuthority.failNext(3, 503);
            fallbackAuthority.failNext(3, 503);

            Anchor anchor = service(primary(), fallback(), configured(secondAuthority, "second-fallback", false, null))
                    .anchorPending().orElseThrow();

            assertThat(anchor.provider()).isEqualTo("second-fallback");
            assertThat(fallbackAuthority.requestCount()).isEqualTo(3);
            assertThat(secondAuthority.requestCount()).isEqualTo(1);
            assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY, RETRY_DELAY, RETRY_DELAY);
        }
    }

    @Test
    void whenEveryProviderFailsNothingIsWrittenAndTheNextRunCatchesUp() {
        long chain = chainWith(1);
        clock.set(T0.plus(FALLBACK_AFTER));
        primaryAuthority.failNext(3, 503);
        fallbackAuthority.failNext(3, 503);
        AnchorService service = service(primary(), fallback());
        long anchors = jdbc.sql("SELECT count(*) FROM anchors").query(Long.class).single();

        assertThat(service.anchorPending()).isEmpty();
        assertThat(jdbc.sql("SELECT count(*) FROM anchors").query(Long.class).single()).isEqualTo(anchors);
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 1))).isEmpty();

        Anchor next = service.anchorPending().orElseThrow();

        assertThat(next.provider()).isEqualTo("primary-tsa");
        assertThat(next.qualified()).isTrue();
        assertThat(leafOf(next, chain).seq()).isEqualTo(1);
    }

    // Qualified coverage (spec section 7, ruling 30): the next qualified anchor covers the backlog.

    @Test
    void aChainOnlyAFallbackCoveredIsCoveredAgainByTheNextQualifiedAnchor() {
        long chain = chainWith(2);
        clock.set(T0.plus(FALLBACK_AFTER));
        primaryAuthority.failNext(3, 503);
        AnchorService service = service(primary(), fallback());
        Anchor byFallback = service.anchorPending().orElseThrow();
        clock.advance(Duration.ofHours(1));

        Anchor byPrimary = service.anchorPending().orElseThrow();

        assertThat(byFallback.qualified()).isFalse();
        assertThat(byPrimary.provider()).isEqualTo("primary-tsa");
        assertThat(byPrimary.qualified()).isTrue();
        assertThat(leafOf(byPrimary, chain).seq()).isEqualTo(2).isEqualTo(leafOf(byFallback, chain).seq());
        assertThat(leafOf(byPrimary, chain).entryHash()).isEqualTo(leafOf(byFallback, chain).entryHash())
                .isEqualTo(in(chain, () -> log.head(chain)).orElseThrow().hash());
        assertThat(service.anchorPending()).isEmpty();
    }

    /** The fallback's anchor already proves the entries existed; only the primary can add a qualified one. */
    @Test
    void whileThePrimaryStaysDownAChainAFallbackCoveredWaitsWithoutAskingTheFallbacks(CapturedOutput output) {
        long chain = chainWith(1);
        clock.set(T0.plus(FALLBACK_AFTER));
        primaryAuthority.failNext(3, 503);
        AnchorService service = service(primary(), fallback());
        service.anchorPending().orElseThrow();
        clock.advance(Duration.ofHours(1));
        primaryAuthority.failNext(3, 503);
        int primaryRequests = primaryAuthority.requestCount();
        int fallbackRequests = fallbackAuthority.requestCount();
        sleeper.clear();

        assertThat(service.anchorPending()).isEmpty();

        assertThat(primaryAuthority.requestCount()).isEqualTo(primaryRequests + 3);
        assertThat(fallbackAuthority.requestCount()).isEqualTo(fallbackRequests);
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
        assertThat(in(chain, () -> jdbc.sql("SELECT count(*) FROM anchor_leaves WHERE chain_id = ?").param(chain)
                .query(Integer.class).single())).isEqualTo(1);
        assertThat(output).contains("anchor: primary provider primary-tsa unavailable; every pending chain is "
                + "covered by an anchor that is not qualified, so no fallback is asked");
    }

    @Test
    void aPrimaryThatIsNotQualifiedDoesNotAnchorAChainItCoveredAgain() {
        long chain = chainWith(1);
        AnchorService service = service(configured(primaryAuthority, "interim-tsa", false, null), fallback());
        Anchor first = service.anchorPending().orElseThrow();
        long other = chainWith(1);

        Anchor second = service.anchorPending().orElseThrow();

        assertThat(first.qualified()).isFalse();
        assertThat(leafOf(first, chain).seq()).isEqualTo(1);
        assertThat(leafOf(second, other).seq()).isEqualTo(1);
        assertThat(second.leaves()).noneMatch(leaf -> leaf.chainId() == chain);
        int requests = primaryAuthority.requestCount();
        assertThat(service.anchorPending()).isEmpty();
        assertThat(primaryAuthority.requestCount()).isEqualTo(requests);
    }

    @Test
    void theQualifiedTreeHoldsAChainOnlyAFallbackCoveredBesideAChainWithNewEntries() {
        long grown = chainWith(1);
        AnchorService service = service(primary(), fallback());
        service.anchorPending().orElseThrow();
        long fallbackOnly = chainWith(1);
        clock.set(T0.plus(FALLBACK_AFTER));
        primaryAuthority.failNext(3, 503);
        Anchor byFallback = service.anchorPending().orElseThrow();
        append(grown);

        Anchor byPrimary = service.anchorPending().orElseThrow();

        assertThat(byFallback.leaves()).extracting(AnchorLeaf::chainId).contains(fallbackOnly).doesNotContain(grown);
        assertThat(byPrimary.qualified()).isTrue();
        assertThat(leafOf(byPrimary, fallbackOnly).seq()).isEqualTo(1);
        assertThat(leafOf(byPrimary, grown).seq()).isEqualTo(2);
        assertThat(byPrimary.leaves()).extracting(AnchorLeaf::chainId).isSorted();
    }

    /** Only entries that no anchor covers count towards {@code fallback-after}. */
    @Test
    void anOldBacklogThatAFallbackCoveredDoesNotStartTheFallbacks(CapturedOutput output) {
        chainWith(2);
        clock.set(T0.plus(FALLBACK_AFTER));
        primaryAuthority.failNext(3, 503);
        AnchorService service = service(primary(), fallback());
        service.anchorPending().orElseThrow();
        clock.advance(Duration.ofHours(2));
        long fresh = chainWith(1);
        clock.advance(Duration.ofMinutes(1));
        primaryAuthority.failNext(3, 503);
        int fallbackRequests = fallbackAuthority.requestCount();

        assertThat(service.anchorPending()).isEmpty();

        assertThat(fallbackAuthority.requestCount()).isEqualTo(fallbackRequests);
        assertThat(in(fresh, () -> service.firstAnchorCovering(fresh, 1))).isEmpty();
        assertThat(output).contains(
                "anchor: primary provider primary-tsa unavailable; the oldest unanchored entry is PT1M old, "
                        + "fallbacks start at PT3H");
    }

    @Test
    void theFallbacksAnchorOnlyChainsWithAnEntryNoAnchorCovers() throws Exception {
        long fallbackOnly = chainWith(1);
        clock.set(T0.plus(FALLBACK_AFTER));
        primaryAuthority.failNext(3, 503);
        AnchorService service = service(primary(), fallback());
        service.anchorPending().orElseThrow();
        long fresh = chainWith(1);
        clock.advance(FALLBACK_AFTER);
        primaryAuthority.failNext(3, 503);

        Anchor anchor = service.anchorPending().orElseThrow();

        assertThat(anchor.provider()).isEqualTo("fallback-tsa");
        assertThat(leafOf(anchor, fresh).seq()).isEqualTo(1);
        assertThat(anchor.leaves()).noneMatch(leaf -> leaf.chainId() == fallbackOnly);
        assertThat(anchor.root()).isEqualTo(Hex.of(MerkleTree.root(leafData(anchor))));
        assertThat(new TimeStampToken(new CMSSignedData(store.get(anchor.tokenSha256()).orElseThrow()))
                .getTimeStampInfo().getMessageImprintDigest()).isEqualTo(Hex.parse(anchor.root()));
    }

    @Test
    void withoutProvidersItLogsAndDoesNothing(CapturedOutput output) {
        long chain = chainWith(1);
        AnchorService service = service();

        assertThat(service.anchorPending()).isEmpty();
        assertThat(output).contains("anchor: no primary timestamp provider configured");
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 1))).isEmpty();
    }

    @Test
    void anInterruptedRetryWaitEndsTheRunAndKeepsTheInterrupt() {
        long chain = chainWith(1);
        primaryAuthority.failNext(1, 503);
        AnchorService service = new AnchorService(jdbc, store, List.of(primary()), properties(), clock,
                duration -> {
                    throw new InterruptedException();
                });
        try {
            assertThat(service.anchorPending()).isEmpty();
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
        assertThat(in(chain, () -> service.firstAnchorCovering(chain, 1))).isEmpty();
        assertThat(service.anchorPending()).isPresent();
    }

    @Test
    void aRunThatStartsWhileAnotherIsInProgressDoesNothingAndWarns(CapturedOutput output) throws Exception {
        long chain = chainWith(1);
        CountDownLatch inProvider = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AnchorService service = service(slowPrimary(inProvider, release));
        Callable<Optional<Anchor>> run = service::anchorPending;

        try (ExecutorService runs = Executors.newFixedThreadPool(2)) {
            Future<Optional<Anchor>> first = runs.submit(run);
            assertThat(inProvider.await(10, TimeUnit.SECONDS)).isTrue();
            clock.advance(STALE_AFTER);
            Future<Optional<Anchor>> second = runs.submit(run);

            assertThat(second.get(5, TimeUnit.SECONDS)).isEmpty();
            release.countDown();
            assertThat(first.get(10, TimeUnit.SECONDS)).isPresent();
        }
        assertThat(lineContaining(output, "anchor: another run is in progress; this run does nothing"))
                .containsPattern("\\bWARN\\b");
        assertThat(output.getAll()).doesNotContain("has not finished");
        assertThat(in(chain, () -> jdbc.sql("SELECT count(*) FROM anchor_leaves WHERE chain_id = ?").param(chain)
                .query(Integer.class).single())).isEqualTo(1);

        append(chain);
        assertThat(service.anchorPending()).isPresent();
    }

    @Test
    void aRunThatStartsWhileAnotherHasRunLongerThanStaleAfterLogsOneError(CapturedOutput output) throws Exception {
        chainWith(1);
        CountDownLatch inProvider = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AnchorService service = service(slowPrimary(inProvider, release));
        Callable<Optional<Anchor>> run = service::anchorPending;

        try (ExecutorService runs = Executors.newFixedThreadPool(2)) {
            Future<Optional<Anchor>> first = runs.submit(run);
            assertThat(inProvider.await(10, TimeUnit.SECONDS)).isTrue();
            clock.advance(STALE_AFTER.plusMinutes(1));
            Future<Optional<Anchor>> second = runs.submit(run);

            assertThat(second.get(5, TimeUnit.SECONDS)).isEmpty();
            release.countDown();
            assertThat(first.get(10, TimeUnit.SECONDS)).isPresent();
        }
        assertThat(lineContaining(output,
                "anchor: the run in progress started 61 minutes ago and has not finished; this run does nothing"))
                .containsPattern("\\bERROR\\b");
        assertThat(output.getAll().lines().filter(line -> line.contains("has not finished"))).hasSize(1);
        assertThat(output.getAll()).doesNotContain("anchor: another run is in progress");
    }

    @Test
    void firstAnchorCoveringRefusesASeqBelowOne() {
        AnchorService service = service(primary());

        assertThatThrownBy(() -> service.firstAnchorCovering(chainWith(1), 0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("seq starts at 1");
    }

    @Test
    void firstQualifiedAnchorCoveringSkipsAnAnchorThatIsNotQualified() {
        long chain = chainWith(1);
        AnchorService plain = service(fallback());
        Anchor interim = plain.anchorPending().orElseThrow();
        assertThat(interim.qualified()).isFalse();

        assertThat(in(chain, () -> plain.firstAnchorCovering(chain, 1))).contains(interim);
        assertThat(in(chain, () -> plain.firstQualifiedAnchorCovering(chain, 1))).isEmpty();

        AnchorService qualifiedService = service(primary());
        Anchor qualified = qualifiedService.anchorPending().orElseThrow();
        assertThat(qualified.qualified()).isTrue();

        assertThat(in(chain, () -> qualifiedService.firstAnchorCovering(chain, 1))).contains(interim);
        assertThat(in(chain, () -> qualifiedService.firstQualifiedAnchorCovering(chain, 1))).contains(qualified);
    }

    @Test
    void firstQualifiedAnchorCoveringIsTheEarliestQualifiedAnchorAtOrAfterTheSeq() {
        long chain = chainWith(1);
        AnchorService service = service(primary());
        Anchor first = service.anchorPending().orElseThrow();
        append(chain);

        assertThat(in(chain, () -> service.firstQualifiedAnchorCovering(chain, 1))).contains(first);
        assertThat(in(chain, () -> service.firstQualifiedAnchorCovering(chain, 2))).isEmpty();

        Anchor second = service.anchorPending().orElseThrow();

        assertThat(in(chain, () -> service.firstQualifiedAnchorCovering(chain, 1))).contains(first);
        assertThat(in(chain, () -> service.firstQualifiedAnchorCovering(chain, 2))).contains(second);
        assertThat(in(chain, () -> service.firstQualifiedAnchorCovering(chain, 3))).isEmpty();
        assertThat(service.firstQualifiedAnchorCovering(-1, 1)).isEmpty();
    }

    @Test
    void firstQualifiedAnchorCoveringRefusesASeqBelowOne() {
        AnchorService service = service(primary());

        assertThatThrownBy(() -> service.firstQualifiedAnchorCovering(chainWith(1), 0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("seq starts at 1");
    }

    /** The highest id is the latest anchor's; covering ids up to it count no anchor made after it was read. */
    @Test
    void coveringIdsCountOnlyTheAnchorsUpToTheGivenId() {
        long chain = chainWith(1);
        AnchorService service = service(primary());
        Anchor first = service.anchorPending().orElseThrow();
        long cut = service.highestId();
        append(chain);
        Anchor second = service.anchorPending().orElseThrow();

        assertThat(cut).isEqualTo(first.id());
        assertThat(service.highestId()).isEqualTo(second.id());
        assertThat(in(chain, () -> service.coveringIds(chain, 2, cut)))
                .isEqualTo(new AnchorService.CoveringIds(null, null));
        assertThat(in(chain, () -> service.coveringIds(chain, 2, second.id())))
                .isEqualTo(new AnchorService.CoveringIds(second.id(), second.id()));
        assertThat(in(chain, () -> service.coveringIds(chain, 1, cut)))
                .isEqualTo(new AnchorService.CoveringIds(first.id(), first.id()));
        assertThat(in(chain, () -> service.coveringIds(chain, 1, 0)))
                .isEqualTo(new AnchorService.CoveringIds(null, null));
        assertThatThrownBy(() -> in(chain, () -> service.coveringIds(chain, 0, cut)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("seq starts at 1");
    }

    @Test
    void anAnchorIsReadByItsId() {
        long chain = chainWith(1);
        AnchorService service = service(primary());
        Anchor written = service.anchorPending().orElseThrow();

        assertThat(in(chain, () -> service.anchor(written.id()))).contains(written);
        assertThat(service.anchor(-1)).isEmpty();
        assertThat(in(chain, () -> service.anchor(written.id())).orElseThrow().leaves())
                .extracting(AnchorLeaf::chainId).contains(chain);
    }

    @Test
    void inclusionProofNeedsAnAnchorWithALeafForTheChain() {
        long anchored = chainWith(1);
        AnchorService service = service(primary());
        Anchor anchor = service.anchorPending().orElseThrow();
        long other = chainWith(1);

        assertThatThrownBy(() -> in(anchored, () -> service.inclusionProof(-1, anchored)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown anchor -1");
        assertThatThrownBy(() -> in(other, () -> service.inclusionProof(anchor.id(), other)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("anchor " + anchor.id() + " has no leaf for chain " + other);
    }

    @Test
    void inclusionProofRefusesAnAnchorWhoseLeavesDoNotGiveItsRoot() {
        long chain = chainWith(1);
        String head = in(chain, () -> log.head(chain)).orElseThrow().hash();
        long forged = ownerJdbc().sql("INSERT INTO anchors "
                        + "(created_at, root, tree_size, provider, qualified, gen_time, token_sha256) "
                        + "VALUES (now(), repeat('0', 64), 1, 'forged', true, now(), repeat('0', 64)) RETURNING id")
                .query(Long.class).single();
        ownerJdbc().sql("INSERT INTO anchor_leaves (anchor_id, leaf_index, chain_id, seq, entry_hash) "
                + "VALUES (?, 0, ?, 1, ?)").params(forged, chain, head).update();

        assertThatThrownBy(() -> in(chain, () -> service(primary()).inclusionProof(forged, chain)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("anchor " + forged + " does not match its stored leaves");
    }

    private AnchorService service(ConfiguredTimestampClient... clients) {
        return new AnchorService(jdbc, store, List.of(clients), properties(), clock, sleeper);
    }

    /** The service reading as the owner, whom row-level security does not bind: the leaves of every chain. */
    private AnchorService asOwner(ConfiguredTimestampClient... clients) {
        return new AnchorService(ownerJdbc(), store, List.of(clients), properties(), clock, sleeper);
    }

    private static AnchorProperties properties() {
        return new AnchorProperties(true, "-", STALE_AFTER, FALLBACK_AFTER, 3, RETRY_DELAY, List.of());
    }

    /** The primary, made to wait inside its provider call until {@code release}; {@code inProvider} says it is there. */
    private ConfiguredTimestampClient slowPrimary(CountDownLatch inProvider, CountDownLatch release) {
        TimestampClient primary = primary().client();
        TimestampClient slow = new TimestampClient() {
            @Override
            public String name() {
                return primary.name();
            }

            @Override
            public boolean qualified() {
                return primary.qualified();
            }

            @Override
            public TimestampResult timestamp(byte[] digest) throws TimestampException {
                inProvider.countDown();
                try {
                    release.await(30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return primary.timestamp(digest);
            }
        };
        return new ConfiguredTimestampClient(slow, null);
    }

    /** The last line of output that contains {@code text}. */
    private static String lineContaining(CapturedOutput output, String text) {
        return output.getAll().lines().filter(line -> line.contains(text)).reduce((first, second) -> second)
                .orElseThrow(() -> new AssertionError("no output line contains: " + text));
    }

    private ConfiguredTimestampClient primary() {
        return configured(primaryAuthority, "primary-tsa", true, null);
    }

    private ConfiguredTimestampClient fallback() {
        return configured(fallbackAuthority, "fallback-tsa", false, null);
    }

    /** A client that trusts the authority's certificate, carrying {@code trustPem} as its bundle. */
    private ConfiguredTimestampClient configured(TestTimestampAuthority authority, String name, boolean qualified,
                                                 byte[] trustPem) {
        return new ConfiguredTimestampClient(new Rfc3161TimestampClient(name, authority.url(), qualified, HTTP,
                Duration.ofSeconds(5), List.of(authority.certificate()), clock, new SecureRandom()), trustPem);
    }

    /** A new tenant chain with {@code entries} entries, recorded at the clock's time, made in its tenant's scope. */
    private long chainWith(int entries) {
        UUID tenant = UUID.randomUUID();
        long chain = scope.call(tenant, () -> log.createTenantChain(tenant));
        for (int i = 0; i < entries; i++) {
            append(chain);
        }
        return chain;
    }

    private void append(long chain) {
        in(chain, () -> log.append(chain, EvidenceType.SOURCE_SNAPSHOT, Map.of("source", "anchor-test"), List.of(),
                "system"));
    }

    /** {@code work} in the scope of the tenant whose chain {@code chain} is, as the owner reads it. */
    private <T> T in(long chain, Supplier<T> work) {
        UUID tenant = ownerJdbc().sql("SELECT tenant_id FROM evidence_chains WHERE id = ?").param(chain)
                .query(UUID.class).single();
        return scope.call(tenant, work);
    }

    private <T> T column(Anchor anchor, String column, Class<T> type) {
        return jdbc.sql("SELECT " + column + " FROM anchors WHERE id = ?").param(anchor.id()).query(type).single();
    }

    private static AnchorLeaf leafOf(Anchor anchor, long chain) {
        return anchor.leaves().stream().filter(leaf -> leaf.chainId() == chain).findFirst().orElseThrow();
    }

    private static List<byte[]> leafData(Anchor anchor) {
        return anchor.leaves().stream().map(leaf -> Hex.parse(leaf.entryHash())).toList();
    }
}
