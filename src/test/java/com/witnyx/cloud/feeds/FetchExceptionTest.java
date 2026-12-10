package com.witnyx.cloud.feeds;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

class FetchExceptionTest {

    @ParameterizedTest
    @CsvSource({
            "REFUSED_URL, REFUSED_URL, refused_url",
            "HTTP_STATUS, HTTP_STATUS, http_status",
            "TOO_LARGE,   TOO_LARGE,   too_large",
            "TIMEOUT,     TIMEOUT,     timeout",
            "NETWORK,     NETWORK,     network"
    })
    void eachKindIsTheFailureWithTheSameWireName(FetchException.Kind kind, Failure failure, String wireName) {
        FetchException e = of(kind);

        assertThat(e.failure()).isSameAs(failure);
        assertThat(e.wireName()).isEqualTo(wireName).isEqualTo(failure.wireName());
    }

    /** {@code not_stored} is the archiver's word for a body it fetched; no fetch failure produces it. */
    @Test
    void everyFailureExceptNotStoredComesFromAKind() {
        assertThat(Arrays.stream(FetchException.Kind.values()).map(kind -> of(kind).failure()))
                .containsExactlyInAnyOrder(Failure.REFUSED_URL, Failure.HTTP_STATUS, Failure.TOO_LARGE,
                        Failure.TIMEOUT, Failure.NETWORK);
    }

    private static FetchException of(FetchException.Kind kind) {
        return kind == FetchException.Kind.HTTP_STATUS
                ? FetchException.httpStatus(503)
                : new FetchException(kind, "fixed text");
    }
}
