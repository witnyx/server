package com.witnyx.cloud.apikey;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link ApiKeys#bearerKey}: the key of an {@code Authorization} header, read without the database (plan C5B1,
 * amendment A8), exactly as {@link ApiKeys#authenticate} reads it.
 */
class BearerKeyTest {

    private static final String KEY = "wxk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    @ParameterizedTest
    @ValueSource(strings = {"Bearer ", "bearer ", "BEARER "})
    void aWellFormedKeyAfterTheSchemeInAnyCaseIsRead(String scheme) {
        assertThat(ApiKeys.bearerKey(scheme + KEY)).hasValue(KEY);
    }

    @ParameterizedTest
    @MethodSource("notAKey")
    void anythingElseIsNoKey(String header) {
        assertThat(ApiKeys.bearerKey(header)).isEmpty();
    }

    static Stream<Arguments> notAKey() {
        return Stream.of(
                Arguments.of(Named.of("no header", null)),
                Arguments.of(Named.of("the scheme alone", "Bearer")),
                Arguments.of(Named.of("the scheme and a space", "Bearer ")),
                Arguments.of(Named.of("another scheme", "Basic dXNlcjpwYXNzd29yZA==")),
                Arguments.of(Named.of("two spaces", "Bearer  " + KEY)),
                Arguments.of(Named.of("a short key", "Bearer wxk_short")),
                Arguments.of(Named.of("a key too long", "Bearer " + KEY + "A")),
                Arguments.of(Named.of("another prefix", "Bearer xyz_" + KEY.substring(4))),
                Arguments.of(Named.of("a character outside base64url", "Bearer " + KEY.substring(0, 46) + "+")));
    }
}
