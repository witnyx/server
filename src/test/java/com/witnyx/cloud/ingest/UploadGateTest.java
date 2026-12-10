package com.witnyx.cloud.ingest;

import com.witnyx.cloud.web.LimitProperties;
import jakarta.servlet.http.Part;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.random.RandomGenerator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The upload gate (plan C5B1, ruling 7, amendment A10 and review ruling R6): a receiving gate of four, two per
 * tenant, that refuses at once, and a parse gate of {@code concurrent-uploads} that an upload waits for. The parse
 * gate's wait is short here, through the package-private constructor.
 */
class UploadGateTest {

    private static final UUID TENANT = UUID.randomUUID();
    private static final UUID OTHER = UUID.randomUUID();
    private static final Duration SHORT_WAIT = Duration.ofMillis(300);

    private final Draws draws = new Draws();
    private final UploadGate gate = new UploadGate(1, SHORT_WAIT, draws);
    private final ExecutorService threads = Executors.newCachedThreadPool();

    @AfterEach
    void stopTheThreads() {
        threads.shutdownNow();
    }

    @Test
    void aTenantHasAtMostTwoUploadsBeingReceived() {
        assertThat(gate.tryReceive(TENANT)).isPresent();
        assertThat(gate.tryReceive(TENANT)).isPresent();

        assertThat(gate.tryReceive(TENANT)).isEmpty();
        assertThat(gate.tryReceive(OTHER)).isPresent();
        assertThat(gate.receiving()).isEqualTo(3);
    }

    @Test
    void theServerReceivesAtMostFourUploadsAtOnceWhateverTheParseCap() {
        for (int i = 0; i < UploadGate.RECEIVING; i++) {
            assertThat(gate.tryReceive(UUID.randomUUID())).isPresent();
        }

        assertThat(gate.tryReceive(TENANT)).isEmpty();
        assertThat(gate.receiving()).isEqualTo(4);
        assertThat(gate.parsing()).isZero();
    }

    @Test
    void closingAPermitFreesItsReceivingPlaceForItsTenantAndForAll() {
        UploadGate.Permit first = gate.tryReceive(TENANT).orElseThrow();
        gate.tryReceive(TENANT).orElseThrow();
        for (int i = 2; i < UploadGate.RECEIVING; i++) {
            gate.tryReceive(UUID.randomUUID()).orElseThrow();
        }
        assertThat(gate.tryReceive(OTHER)).isEmpty();

        first.close();

        assertThat(gate.receiving()).isEqualTo(3);
        assertThat(gate.tryReceive(TENANT)).isPresent();
    }

    @Test
    void closingAPermitTwiceFreesItsPlacesOnce() {
        UploadGate.Permit permit = gate.tryReceive(TENANT).orElseThrow();
        gate.tryReceive(TENANT).orElseThrow();
        assertThat(permit.awaitParse()).isTrue();

        permit.close();
        permit.close();

        assertThat(gate.receiving()).isOne();
        assertThat(gate.parsing()).isZero();
        assertThat(gate.tryReceive(TENANT)).isPresent();
        assertThat(gate.tryReceive(TENANT)).isEmpty();
    }

    @Test
    void anUploadTakesAFreeParsePlaceAtOnceAndKeepsIt() {
        UploadGate.Permit permit = gate.tryReceive(TENANT).orElseThrow();

        assertThat(permit.awaitParse()).isTrue();
        assertThat(permit.awaitParse()).as("asked again").isTrue();

        assertThat(gate.parsing()).isOne();
        assertThat(gate.waitingToParse()).isZero();
    }

    /** A slow body holds only its receiving place: another tenant's upload is received and parsed beside it. */
    @Test
    void anUploadStillBeingReceivedLeavesTheParsePlaceToOthers() {
        gate.tryReceive(TENANT).orElseThrow();

        UploadGate.Permit other = gate.tryReceive(OTHER).orElseThrow();

        assertThat(other.awaitParse()).isTrue();
    }

    @Test
    void anUploadWaitsForTheParsePlaceAndGetsItOnceItIsFreed() throws Exception {
        UploadGate gate = new UploadGate(1, Duration.ofSeconds(30), draws);
        UploadGate.Permit first = gate.tryReceive(TENANT).orElseThrow();
        assertThat(first.awaitParse()).isTrue();
        UploadGate.Permit second = gate.tryReceive(OTHER).orElseThrow();
        Future<Boolean> waited = threads.submit(second::awaitParse);
        until(() -> gate.waitingToParse() == 1);

        first.close();

        assertThat(waited.get(10, TimeUnit.SECONDS)).isTrue();
        assertThat(gate.parsing()).isOne();
        assertThat(gate.receiving()).isOne();
    }

    @Test
    void anUploadThatWaitedTheWholeWaitGetsNoParsePlace() {
        gate.tryReceive(TENANT).orElseThrow().awaitParse();
        UploadGate.Permit second = gate.tryReceive(OTHER).orElseThrow();
        long start = System.nanoTime();

        boolean parsing = second.awaitParse();

        assertThat(parsing).isFalse();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(SHORT_WAIT);
        second.close();
        assertThat(gate.receiving()).isOne();
        assertThat(gate.parsing()).isOne();
    }

    /** The parse gate is fair: the places go in the order the uploads asked for them. */
    @Test
    void theParsePlacesGoInTheOrderTheUploadsAskedForThem() throws Exception {
        UploadGate gate = new UploadGate(1, Duration.ofSeconds(30), draws);
        UploadGate.Permit holder = gate.tryReceive(TENANT).orElseThrow();
        holder.awaitParse();
        List<String> order = new ArrayList<>();
        List<UploadGate.Permit> waiting = new ArrayList<>();
        List<Future<?>> done = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            UploadGate.Permit permit = gate.tryReceive(UUID.randomUUID()).orElseThrow();
            String name = "upload " + i;
            waiting.add(permit);
            int queued = i + 1;
            done.add(threads.submit(() -> {
                if (permit.awaitParse()) {
                    synchronized (order) {
                        order.add(name);
                    }
                }
                return null;
            }));
            until(() -> gate.waitingToParse() == queued);
        }

        holder.close();
        for (int i = 0; i < 3; i++) {
            int seen = i + 1;
            until(() -> sizeOf(order) == seen);
            waiting.get(i).close();
        }

        for (Future<?> future : done) {
            future.get(10, TimeUnit.SECONDS);
        }
        assertThat(order).containsExactly("upload 0", "upload 1", "upload 2");
    }

    @Test
    void closingFreesTheParsePlaceAndTheReceivingPlace() {
        UploadGate.Permit permit = gate.tryReceive(TENANT).orElseThrow();
        permit.awaitParse();

        permit.close();

        assertThat(gate.receiving()).isZero();
        assertThat(gate.parsing()).isZero();
        assertThat(gate.tryReceive(OTHER).orElseThrow().awaitParse()).isTrue();
    }

    /** The temporary disk never holds the files of more uploads than the receiving gate admits. */
    @Test
    void thePartsFilesAreDeletedBeforeThePlacesAreFreed() {
        UploadGate.Permit permit = gate.tryReceive(TENANT).orElseThrow();
        permit.awaitParse();
        List<String> seen = new ArrayList<>();
        FakePart metadata = new FakePart("metadata", () -> seen.add(places()));
        FakePart sbom = new FakePart("sbom", () -> seen.add(places()));
        permit.deleteOnClose(List.of(metadata, sbom));

        permit.close();

        assertThat(seen).containsExactly("receiving 1, parsing 1", "receiving 1, parsing 1");
        assertThat(metadata.deleted).isTrue();
        assertThat(sbom.deleted).isTrue();
        assertThat(places()).isEqualTo("receiving 0, parsing 0");
    }

    @Test
    void aPartThatCannotBeDeletedStillLetsTheOthersBeDeletedAndThePlacesBeFreed() {
        UploadGate.Permit permit = gate.tryReceive(TENANT).orElseThrow();
        FakePart stuck = new FakePart("metadata", () -> {
            throw new IOException("stuck");
        });
        FakePart sbom = new FakePart("sbom", () -> {
        });
        permit.deleteOnClose(List.of(stuck, sbom));

        permit.close();

        assertThat(sbom.deleted).isTrue();
        assertThat(places()).isEqualTo("receiving 0, parsing 0");
    }

    @Test
    void anInterruptedWaitGetsNoParsePlaceAndKeepsTheInterrupt() throws Exception {
        UploadGate gate = new UploadGate(1, Duration.ofSeconds(30), draws);
        gate.tryReceive(TENANT).orElseThrow().awaitParse();
        UploadGate.Permit second = gate.tryReceive(OTHER).orElseThrow();

        CompletableFuture<String> outcome = CompletableFuture.supplyAsync(() -> {
            Thread.currentThread().interrupt();
            boolean parsing = second.awaitParse();
            return parsing + ", interrupted " + Thread.interrupted();
        }, threads);

        assertThat(outcome.get(10, TimeUnit.SECONDS)).isEqualTo("false, interrupted true");
        assertThat(gate.parsing()).isOne();
    }

    @Test
    void aClosedPermitWaitsForNothing() {
        UploadGate.Permit permit = gate.tryReceive(TENANT).orElseThrow();
        permit.close();

        assertThatThrownBy(permit::awaitParse).isInstanceOf(IllegalStateException.class)
                .hasMessage("the permit is closed");
    }

    @Test
    void theSettingIsTheParseCapTheWaitIsThirtySecondsAndRetryAfterIsFiveToFifteenSeconds() {
        UploadGate fromSettings = new UploadGate(new LimitProperties(20, 20, 2, 5_000, 10_000, 1_000, 100, 5, 50, 5, 100_000));

        assertThat(fromSettings.parsePlaces()).isEqualTo(2);
        assertThat(fromSettings.parseWait()).isEqualTo(Duration.ofSeconds(30));
        assertThat(fromSettings.tryReceive(TENANT).orElseThrow().awaitParse()).isTrue();
        assertThat(fromSettings.tryReceive(TENANT).orElseThrow().awaitParse()).isTrue();
        assertThat(fromSettings.parsing()).isEqualTo(2);
        for (int i = 0; i < 100; i++) {
            assertThat(fromSettings.retryAfter()).isBetween(Duration.ofSeconds(5), Duration.ofSeconds(15));
        }
    }

    @Test
    void theCapMustBeAtLeastOne() {
        assertThatThrownBy(() -> new UploadGate(0, SHORT_WAIT, draws))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("concurrentUploads must be at least 1");
    }

    /** The random source is asked for a whole number of seconds from 5 to 15, both included. */
    @Test
    void retryAfterIsFiveToFifteenSecondsFromTheRandomSource() {
        assertThat(gate.retryAfter()).isEqualTo(Duration.ofSeconds(5));
        draws.highest = true;
        assertThat(gate.retryAfter()).isEqualTo(Duration.ofSeconds(15));

        assertThat(draws.asked).containsExactly("5..16", "5..16");
    }

    private String places() {
        return "receiving " + gate.receiving() + ", parsing " + gate.parsing();
    }

    private static int sizeOf(List<String> list) {
        synchronized (list) {
            return list.size();
        }
    }

    /** Spins until {@code condition} holds, for at most ten seconds. */
    private static void until(BooleanSupplier condition) {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("the condition did not hold within ten seconds");
            }
            Thread.onSpinWait();
        }
    }

    /** What a fake part does when it is deleted. */
    @FunctionalInterface
    private interface OnDelete {

        void run() throws IOException;
    }

    /** A part that only records that it was deleted. */
    private static final class FakePart implements Part {

        private final String name;
        private final OnDelete onDelete;
        boolean deleted;

        FakePart(String name, OnDelete onDelete) {
            this.name = name;
            this.onDelete = onDelete;
        }

        @Override
        public void delete() throws IOException {
            onDelete.run();
            deleted = true;
        }

        @Override
        public String getName() {
            return name;
        }

        @Override
        public InputStream getInputStream() {
            return InputStream.nullInputStream();
        }

        @Override
        public String getContentType() {
            return null;
        }

        @Override
        public String getSubmittedFileName() {
            return null;
        }

        @Override
        public long getSize() {
            return 0;
        }

        @Override
        public void write(String fileName) {
            throw new UnsupportedOperationException("a fake part is never written");
        }

        @Override
        public String getHeader(String header) {
            return null;
        }

        @Override
        public Collection<String> getHeaders(String header) {
            return List.of();
        }

        @Override
        public Collection<String> getHeaderNames() {
            return List.of();
        }
    }

    /** A random source that records each bounded draw and answers its lowest or highest value. */
    private static final class Draws implements RandomGenerator {

        final List<String> asked = new ArrayList<>();
        boolean highest;

        @Override
        public long nextLong() {
            throw new UnsupportedOperationException("only bounded draws are expected");
        }

        @Override
        public long nextLong(long origin, long bound) {
            asked.add(origin + ".." + bound);
            return highest ? bound - 1 : origin;
        }
    }
}
