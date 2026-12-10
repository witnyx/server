package com.witnyx.cloud.ingest;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** The bounds on one package URL that a report's findings share with the SBOM pass (scan F9). */
class PurlBoundsTest {

    @Test
    void theBoundsAreTheSbomPasssOwn() {
        assertThat(PurlBounds.MAX_LENGTH).isEqualTo(SbomIntake.MAX_TEXT).isEqualTo(2048);
        assertThat(PurlBounds.MAX_SLASHES).isEqualTo(SbomValueCount.MAX_PURL_SLASHES).isEqualTo(16);
    }

    @Test
    void anOrdinaryPurlIsWithinTheBounds() {
        assertThat(PurlBounds.within("pkg:maven/org.example/a@1.0?type=jar#sub/path")).isTrue();
        assertThat(PurlBounds.within("")).isTrue();
    }

    @Test
    void aPurlOfExactlyTheMaximumLengthIsWithinAndOneMoreIsNot() {
        String atTheBound = "pkg:npm/" + "a".repeat(2048 - 8);

        assertThat(PurlBounds.within(atTheBound)).isTrue();
        assertThat(PurlBounds.tooLong(atTheBound)).isFalse();
        assertThat(PurlBounds.within(atTheBound + "a")).isFalse();
        assertThat(PurlBounds.tooLong(atTheBound + "a")).isTrue();
    }

    @Test
    void sixteenSlashesAfterTheSchemeAreWithinAndSeventeenAreNot() {
        assertThat(PurlBounds.within("pkg:" + "/".repeat(16) + "npm/a")).isTrue();
        assertThat(PurlBounds.within("pkg:" + "/".repeat(17) + "npm/a")).isFalse();
        assertThat(PurlBounds.tooManySlashes("pkg:" + "/".repeat(17) + "npm/a")).isTrue();
    }

    @Test
    void theSchemeIsFoundAfterTheWhiteSpaceTheCoreTrims() {
        assertThat(PurlBounds.within("  \t pkg:" + "/".repeat(17))).isFalse();
    }

    @Test
    void slashesAnywhereButRightAfterTheSchemeDoNotCount() {
        assertThat(PurlBounds.within("pkg:npm" + "/".repeat(500))).isTrue();
        assertThat(PurlBounds.within("http:" + "/".repeat(500))).isTrue();
    }

    @Test
    void aMillionSlashesAreRefusedWithoutTheValueBeingCopied() {
        assertThat(PurlBounds.within("pkg:" + "/".repeat(1_000_000))).isFalse();
    }

    @Test
    void anAbsentValueIsWithin() {
        assertThat(PurlBounds.within(null)).isTrue();
    }
}
