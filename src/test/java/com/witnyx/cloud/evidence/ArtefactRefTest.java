package com.witnyx.cloud.evidence;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ArtefactRefTest {

    private static final String SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    @ParameterizedTest
    @ValueSource(strings = {"body", "a", "0", "token.der", "x_1-2", "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01"})
    void acceptsLowercaseNamesUpTo64Characters(String name) {
        ArtefactRef ref = new ArtefactRef(name, SHA);
        assertThat(ref.name()).isEqualTo(name);
        assertThat(ref.sha256()).isEqualTo(SHA);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"Body", "-a", ".a", "_a", "a/b", "a b", "../x",
            "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz012"})
    void refusesOtherNames(String name) {
        assertThatThrownBy(() -> new ArtefactRef(name, SHA))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("artefact name");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85"})
    void refusesAnythingButASha256Hex(String sha256) {
        assertThatThrownBy(() -> new ArtefactRef("body", sha256))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("artefact sha256");
    }
}
