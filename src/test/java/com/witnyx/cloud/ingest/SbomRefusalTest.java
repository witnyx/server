package com.witnyx.cloud.ingest;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/**
 * Plan C5B2, ruling 14: an SBOM refused at one of {@link SbomValueCount}'s bounds is a {@link SbomRefusal} that
 * names the bound, so that {@link DeployController} can say in its log which bound it was. The answer stays the
 * contract's {@code 413 too_large} with the SBOM's one message and no field, whatever the bound, and each bound has a
 * name of fixed text.
 */
class SbomRefusalTest {

    private static final String SBOM_MESSAGE = "the SBOM holds more values than the service accepts";

    /**
     * A CycloneDX JSON SBOM just past {@code bound} and within every other bound. The switch has no default, so a new
     * bound does not compile until it has an SBOM here.
     */
    static byte[] sbomOver(SbomValueCount.Over bound) {
        return switch (bound) {
            case VALUES -> PartValueCapsTest.jsonSbom(SbomIntake.MAX_JSON_TOKENS + 1);
            case LONG_VALUE -> withComponent("\"name\": \"" + "x".repeat(SbomValueCount.MAX_STRING + 1) + "\"");
            case DESCRIBED -> SbomValueCountTest.spdx(0, SbomValueCount.MAX_DESCRIBED + 1, "DESCRIBES");
            case PURL_SLASHES -> withComponent("\"name\": \"n\", \"purl\": \"pkg:"
                    + "/".repeat(SbomValueCount.MAX_PURL_SLASHES + 1) + "npm/n@1\"");
            case REF_PROBES -> refsWithOneHashCode(32_000);
            case PURL_HASHES -> purlsWithOneHashCode(SbomValueCount.MAX_SAME_HASH + 1);
        };
    }

    /** A CycloneDX JSON SBOM of one component with these members. */
    static byte[] withComponent(String members) {
        return utf8("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"components\": [{" + members + "}]}");
    }

    /**
     * One component and {@code count} dependency refs that share one hash code: 32,000 of them would make the core's
     * set probe more than 10^9 times (plan C5B1, ruling R24).
     */
    private static byte[] refsWithOneHashCode(int count) {
        StringBuilder sbom = new StringBuilder("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", "
                + "\"components\": [{\"type\": \"library\", \"name\": \"n\"}], \"dependencies\": [");
        for (int i = 0; i < count; i++) {
            sbom.append(i == 0 ? "" : ", ").append("{\"ref\": \"").append(SbomValueCountTest.oneHash(i, 20))
                    .append("\"}");
        }
        return utf8(sbom.append("]}").toString());
    }

    /** {@code count} components whose package URLs differ and share one hash code. */
    private static byte[] purlsWithOneHashCode(int count) {
        StringBuilder sbom = new StringBuilder("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", "
                + "\"components\": [");
        for (int i = 0; i < count; i++) {
            sbom.append(i == 0 ? "" : ", ").append("{\"type\": \"library\", \"name\": \"n\", ")
                    .append("\"purl\": \"pkg:generic/g/").append(SbomValueCountTest.oneHash(i, 7)).append("@1\"}");
        }
        return utf8(sbom.append("]}").toString());
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    @ParameterizedTest
    @EnumSource(SbomValueCount.Over.class)
    void anSbomOverABoundIsRefusedWithThatBoundBeforeTheCoreReadsIt(SbomValueCount.Over bound) {
        AtomicInteger calls = new AtomicInteger();

        SbomRefusal refusal = catchThrowableOfType(SbomRefusal.class, () -> SbomIntake.read(sbomOver(bound),
                (bytes, source) -> {
                    calls.incrementAndGet();
                    throw new IllegalStateException("not reached");
                }));

        assertThat(refusal).as("refused").isNotNull();
        assertThat(refusal.bound()).isEqualTo(bound);
        assertThat(calls).hasValue(0);
    }

    /** The bound is only for the log: the answer is the SBOM's one {@code 413}, as plan C5B1 has it. */
    @ParameterizedTest
    @EnumSource(SbomValueCount.Over.class)
    void everyBoundIsAnsweredAlikeWithTheSbomsOneMessage(SbomValueCount.Over bound) {
        SbomRefusal refusal = new SbomRefusal(bound);

        assertThat(refusal).isInstanceOf(IngestException.class);
        assertThat(refusal.error()).isEqualTo(IngestError.TOO_LARGE);
        assertThat(refusal.field()).isNull();
        assertThat(refusal.getMessage()).isEqualTo(SBOM_MESSAGE).isEqualTo(IngestErrors.SBOM_TOO_MANY_VALUES);
        assertThat(refusal.getCause()).isNull();
        assertThat(refusal.bound()).isEqualTo(bound);
    }

    @Test
    void aRefusalAlwaysNamesItsBound() {
        assertThatThrownBy(() -> new SbomRefusal(null)).isInstanceOf(NullPointerException.class).hasMessage("bound");
    }

    /** Ruling 14's names, in the bounds' order: fixed text, one for each bound. */
    @Test
    void eachBoundHasTheNameOfRuling14() {
        assertThat(Arrays.stream(SbomValueCount.Over.values()).map(DeployController::boundName)).containsExactly(
                "values", "long value", "describes", "purl slashes", "dependency references", "purl hashes");
    }
}
