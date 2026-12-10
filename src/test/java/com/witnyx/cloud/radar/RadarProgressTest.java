package com.witnyx.cloud.radar;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Remediation's cursor (plan C3, ruling 8): one row per tenant that only moves forward. */
class RadarProgressTest extends DatabaseTest {

    private static final Instant T1 = Instant.parse("2026-11-16T09:55:00.123456789Z");
    private static final Instant T2 = Instant.parse("2026-11-16T10:55:00Z");
    private static final Instant T3 = Instant.parse("2026-11-16T11:55:00Z");

    @Autowired
    RadarProgress progress;

    @Autowired
    TenantDirectory directory;

    @Autowired
    MutableClock clock;

    @BeforeEach
    void setUp() {
        clock.set(TEST_START);
    }

    private UUID tenant() {
        return directory.createTenant("Radar progress " + UUID.randomUUID()).id();
    }

    /** The stored time, read as the owner. */
    private static Instant updatedAt(UUID tenant) {
        return ownerJdbc().sql("SELECT updated_at FROM radar_progress WHERE tenant_id = ?").param(tenant)
                .query(OffsetDateTime.class).single().toInstant();
    }

    @Test
    void aTenantWithoutARowIsAtZero() {
        UUID tenant = tenant();

        assertThat(progress.deploySeq(tenant)).isZero();
        assertThat(ownerJdbc().sql("SELECT count(*) FROM radar_progress WHERE tenant_id = ?").param(tenant)
                .query(Long.class).single()).isZero();
    }

    @Test
    void advanceStoresTheSeqAndTheTimeAndNeverMovesBack() {
        UUID tenant = tenant();
        clock.set(T1);
        progress.advance(tenant, 7);

        assertThat(progress.deploySeq(tenant)).isEqualTo(7);
        assertThat(updatedAt(tenant)).isEqualTo(Instant.parse("2026-11-16T09:55:00.123Z"));

        clock.set(T2);
        progress.advance(tenant, 12);
        assertThat(progress.deploySeq(tenant)).isEqualTo(12);
        assertThat(updatedAt(tenant)).isEqualTo(T2);

        // a lower or equal seq changes nothing, not even the time
        clock.set(T3);
        progress.advance(tenant, 9);
        progress.advance(tenant, 12);
        assertThat(progress.deploySeq(tenant)).isEqualTo(12);
        assertThat(updatedAt(tenant)).isEqualTo(T2);
    }

    @Test
    void eachTenantHasItsOwnCursor() {
        UUID mine = tenant();
        UUID theirs = tenant();

        progress.advance(mine, 5);
        assertThat(progress.deploySeq(theirs)).isZero();

        progress.advance(theirs, 3);
        assertThat(progress.deploySeq(mine)).isEqualTo(5);
        assertThat(progress.deploySeq(theirs)).isEqualTo(3);
    }

    @Test
    void aNegativeSeqIsRefused() {
        UUID tenant = tenant();

        assertThatThrownBy(() -> progress.advance(tenant, -1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("seq must not be negative");
        assertThat(progress.deploySeq(tenant)).isZero();
    }
}
