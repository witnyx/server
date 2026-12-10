package com.witnyx.cloud.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HexTest {

    @Test
    void formatsBytesAsLowercaseHex() {
        assertThat(Hex.of(new byte[] {0x00, 0x0f, (byte) 0xab, (byte) 0xff, 0x10})).isEqualTo("000fabff10");
    }

    @Test
    void formatsNoBytesAsTheEmptyString() {
        assertThat(Hex.of(new byte[0])).isEmpty();
    }

    @Test
    void parsesLowercaseHexBackToTheSameBytes() {
        assertThat(Hex.parse("000fabff10")).isEqualTo(new byte[] {0x00, 0x0f, (byte) 0xab, (byte) 0xff, 0x10});
    }

    @Test
    void parsesTheEmptyStringAsNoBytes() {
        assertThat(Hex.parse("")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "abc", "AB", "0A", "0g", "zz", " 00", "00 ", "0x00", "-1"})
    void refusesAnythingButEvenLengthLowercaseHex(String text) {
        assertThatThrownBy(() -> Hex.parse(text))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("not lowercase hex");
    }
}
