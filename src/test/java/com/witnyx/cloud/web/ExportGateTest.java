package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/** {@link ExportGate} (plan C5A, amendment A25): one export per tenant, two in all, refused at once, never queued. */
class ExportGateTest {

    private final ExportGate gate = new ExportGate();

    @Test
    void aTenantHasOneExportAtATime() {
        UUID tenant = UUID.randomUUID();

        Optional<ExportGate.Permit> first = gate.tryEnter(tenant);

        assertThat(first).isPresent();
        assertThat(gate.tryEnter(tenant)).isEmpty();
        first.orElseThrow().close();
        assertThat(gate.tryEnter(tenant)).isPresent();
    }

    @Test
    void twoExportsRunAtOnceInAll() {
        ExportGate.Permit a = gate.tryEnter(UUID.randomUUID()).orElseThrow();
        gate.tryEnter(UUID.randomUUID()).orElseThrow();
        UUID third = UUID.randomUUID();

        assertThat(gate.tryEnter(third)).isEmpty();
        a.close();
        assertThat(gate.tryEnter(third)).isPresent();
        assertThat(gate.tryEnter(UUID.randomUUID())).isEmpty();
    }

    /** A permit closed a second time does not free the place a later export of its tenant holds. */
    @Test
    void closingAPermitTwiceFreesItsPlaceOnce() {
        UUID tenant = UUID.randomUUID();
        ExportGate.Permit first = gate.tryEnter(tenant).orElseThrow();
        first.close();
        ExportGate.Permit second = gate.tryEnter(tenant).orElseThrow();

        first.close();

        assertThat(gate.tryEnter(tenant)).isEmpty();
        second.close();
        assertThat(gate.tryEnter(tenant)).isPresent();
    }

    @Test
    void ofManyRequestsForOneTenantAtOnceExactlyOneEnters() throws Exception {
        UUID tenant = UUID.randomUUID();
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(8)) {
            for (int i = 0; i < 8; i++) {
                results.add(pool.submit(() -> {
                    start.await();
                    return gate.tryEnter(tenant).isPresent();
                }));
            }
            start.countDown();
            int entered = 0;
            for (Future<Boolean> result : results) {
                entered += result.get(30, TimeUnit.SECONDS) ? 1 : 0;
            }
            assertThat(entered).isOne();
        }
    }
}
