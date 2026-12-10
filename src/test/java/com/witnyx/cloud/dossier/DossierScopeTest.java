package com.witnyx.cloud.dossier;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Ruling 1's two scopes: a service and a period, or one vulnerability; the unused members are null. */
class DossierScopeTest {

    private static final UUID SERVICE = UUID.fromString("0e6f3c2a-8d41-4b7e-a1c5-2f9e7d3b6a10");
    private static final Instant FROM = Instant.parse("2026-11-01T00:00:00.000999Z");
    private static final Instant TO = Instant.parse("2026-11-15T00:00:00Z");

    @Test
    void serviceScopeHasAServiceAndAPeriodCutToMilliseconds() {
        DossierScope scope = DossierScope.service(SERVICE, FROM, TO);

        assertThat(scope.kind()).isEqualTo(DossierScope.Kind.SERVICE);
        assertThat(scope.service()).isEqualTo(SERVICE);
        assertThat(scope.vulnerability()).isNull();
        assertThat(scope.from()).isEqualTo(Instant.parse("2026-11-01T00:00:00Z"));
        assertThat(scope.to()).isEqualTo(TO);
    }

    /** The order is checked after the cut, so two instants inside one millisecond are not a period. */
    @Test
    void serviceScopeRefusesAPeriodThatDoesNotMoveForward() {
        Instant sameMillisecond = Instant.parse("2026-11-01T00:00:00.000500Z");

        assertThatThrownBy(() -> DossierScope.service(SERVICE, TO, FROM))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("from must be before to");
        assertThatThrownBy(() -> DossierScope.service(SERVICE, TO, TO))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("from must be before to");
        assertThatThrownBy(() -> DossierScope.service(SERVICE, sameMillisecond, FROM))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("from must be before to");
    }

    @Test
    void serviceScopeRefusesNulls() {
        assertThatThrownBy(() -> DossierScope.service(null, FROM, TO))
                .isInstanceOf(NullPointerException.class).hasMessage("service");
        assertThatThrownBy(() -> DossierScope.service(SERVICE, null, TO))
                .isInstanceOf(NullPointerException.class).hasMessage("from");
        assertThatThrownBy(() -> DossierScope.service(SERVICE, FROM, null))
                .isInstanceOf(NullPointerException.class).hasMessage("to");
    }

    @ParameterizedTest
    @ValueSource(strings = {"CVE-2024-3094", "GHSA-jfh8-c2jp-5v3q", "PYSEC-2024-1", "RUSTSEC-2024:0001", "go.1",
            "ab"})
    void vulnerabilityScopeHasOnlyTheIdentifier(String id) {
        DossierScope scope = DossierScope.vulnerability(id);

        assertThat(scope.kind()).isEqualTo(DossierScope.Kind.VULNERABILITY);
        assertThat(scope.vulnerability()).isEqualTo(id);
        assertThat(scope.service()).isNull();
        assertThat(scope.from()).isNull();
        assertThat(scope.to()).isNull();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"C", "1CVE-2024-1", "-CVE", "CVE 2024 1", "CVE/2024", "CVE-2024-1\n"})
    void vulnerabilityScopeRefusesAnythingButAnIdentifier(String id) {
        assertThatThrownBy(() -> DossierScope.vulnerability(id))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("vulnerability must be an identifier");
    }

    @Test
    void vulnerabilityScopeRefusesInvisibleAndOverlongIdentifiers() {
        for (String id : new String[] {"CVE-2024-1" + (char) 0x202E, "CVE" + (char) 0x00A0 + "1",
                "C" + "1".repeat(128)}) {
            assertThatThrownBy(() -> DossierScope.vulnerability(id))
                    .isInstanceOf(IllegalArgumentException.class).hasMessage("vulnerability must be an identifier");
        }
        assertThat(DossierScope.vulnerability("C" + "1".repeat(127)).vulnerability()).hasSize(128);
    }

    /** The canonical constructor keeps the same rules, so no scope mixes the two kinds. */
    @Test
    void neitherKindCarriesTheOthersMembers() {
        assertThatThrownBy(() -> new DossierScope(null, SERVICE, null, FROM, TO))
                .isInstanceOf(NullPointerException.class).hasMessage("kind");
        assertThatThrownBy(() -> new DossierScope(DossierScope.Kind.SERVICE, SERVICE, "CVE-2024-3094", FROM, TO))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("a service scope has no vulnerability");
        assertThatThrownBy(() -> new DossierScope(DossierScope.Kind.VULNERABILITY, SERVICE, "CVE-2024-3094", null,
                null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a vulnerability scope has no service or period");
        assertThatThrownBy(() -> new DossierScope(DossierScope.Kind.VULNERABILITY, null, "CVE-2024-3094", FROM,
                null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a vulnerability scope has no service or period");
    }

    @Test
    void kindsHaveWireNames() {
        assertThat(DossierScope.Kind.SERVICE.wireName()).isEqualTo("service");
        assertThat(DossierScope.Kind.VULNERABILITY.wireName()).isEqualTo("vulnerability");
    }
}
