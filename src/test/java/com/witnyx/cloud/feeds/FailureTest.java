package com.witnyx.cloud.feeds;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FailureTest {

    /** Evidence already holds these words, so this list only ever grows at the end. */
    @Test
    void theWireNamesAreFixed() {
        assertThat(Arrays.stream(Failure.values()).map(Failure::wireName))
                .containsExactly("refused_url", "http_status", "too_large", "timeout", "network", "not_stored");
    }

    @ParameterizedTest
    @EnumSource(Failure.class)
    void fromWireNameReturnsTheConstant(Failure failure) {
        assertThat(Failure.fromWireName(failure.wireName())).isSameAs(failure);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "unknown", "NETWORK", "Not_Stored", "not-stored", " timeout", "timeout "})
    void fromWireNameRefusesAnyOtherTextWithoutQuotingIt(String text) {
        assertThatThrownBy(() -> Failure.fromWireName(text))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown failure wire name");
    }
}
