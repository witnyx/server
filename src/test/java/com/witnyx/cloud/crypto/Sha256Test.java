package com.witnyx.cloud.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/** The expected digests are the FIPS 180-2 examples, also checked with {@code shasum -a 256}. */
class Sha256Test {

    @Test
    void digestOfNoBytesIsTheKnownEmptyDigest() {
        assertThat(Hex.of(Sha256.digest(new byte[0])))
                .isEqualTo("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    @Test
    void digestIs32Bytes() {
        assertThat(Sha256.digest("anything".getBytes(StandardCharsets.US_ASCII))).hasSize(32);
    }

    @Test
    void hexOfAbcMatchesFips180() {
        assertThat(Sha256.hex("abc".getBytes(StandardCharsets.US_ASCII)))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void hexOfTheTwoBlockMessageMatchesFips180() {
        byte[] message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".getBytes(StandardCharsets.US_ASCII);
        assertThat(Sha256.hex(message))
                .isEqualTo("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    @Test
    void isHexAcceptsExactly64LowercaseHexCharacters() {
        assertThat(Sha256.isHex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")).isTrue();
        assertThat(Sha256.isHex("0".repeat(64))).isTrue();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550",
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "g3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "../../../../../../../../../../../../../../../../../../../../../."})
    void isHexRefusesEverythingElse(String text) {
        assertThat(Sha256.isHex(text)).isFalse();
    }
}
