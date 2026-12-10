package com.witnyx.cloud.demo;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.SecureRandom;

import static org.assertj.core.api.Assertions.assertThat;

/** The demo's per-start sign-in code (plan M9c, ruling M9c-3). */
class DemoSignInCodeTest {

    private final SecureRandom random = new SecureRandom();

    @Test
    void aCodeIs24CharactersOfTheAlphabet() {
        DemoSignInCode code = DemoSignInCode.random(random);

        assertThat(code.value()).matches("^[2-9a-km-np-z]{24}$").hasSize(DemoSignInCode.LENGTH);
        assertThat(DemoSignInCode.ALPHABET).isEqualTo("23456789abcdefghijkmnpqrstuvwxyz");
    }

    @Test
    void twoCodesDiffer() {
        assertThat(DemoSignInCode.random(random).value()).isNotEqualTo(DemoSignInCode.random(random).value());
    }

    @Test
    void theRightCodeMatches() {
        DemoSignInCode code = DemoSignInCode.random(random);

        assertThat(code.matches(code.value())).isTrue();
    }

    @Test
    void matchesIgnoresCaseAndSurroundingSpaces() {
        DemoSignInCode code = DemoSignInCode.random(random);

        assertThat(code.matches("  " + code.value().toUpperCase() + "\n")).isTrue();
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", " ", "abc", "23456789abcdefghijkmnpqr", "x"})
    void aWrongShortEmptyOrNullCodeDoesNotMatch(String candidate) {
        DemoSignInCode code = DemoSignInCode.random(random);

        assertThat(code.matches(candidate)).isFalse();
    }

    @Test
    void aCodeOfTheRightLengthButOneCharacterOffDoesNotMatch() {
        DemoSignInCode code = DemoSignInCode.random(random);
        String value = code.value();
        char first = value.charAt(0) == '2' ? '3' : '2';

        assertThat(code.matches(first + value.substring(1))).isFalse();
        assertThat(code.matches(value + value)).isFalse();
    }

    @Test
    void theLogLineIsExact() {
        DemoSignInCode code = DemoSignInCode.random(random);

        assertThat(code.logLine()).isEqualTo("demo: sign in with code " + code.value());
    }

    @Test
    void toStringHidesTheCode() {
        DemoSignInCode code = DemoSignInCode.random(random);

        assertThat(code.toString()).isEqualTo("DemoSignInCode[hidden]").doesNotContain(code.value());
    }
}
