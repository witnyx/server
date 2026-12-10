package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The API's times (plan C5A, ruling 12 and amendment A20), on Spring Boot's own JSON mapper, the one Spring MVC
 * writes answers with. The upload's answer writes its time as text itself, so its tests prove it unchanged.
 */
class ApiJsonTest extends DatabaseTest {

    @Autowired
    JsonMapper json;

    record Answer(Instant at, @Nullable Instant closedAt) {
    }

    @Test
    void anInstantIsWrittenInUtcWithMilliseconds() {
        assertThat(json.writeValueAsString(new Answer(Instant.parse("2026-11-16T07:15:00Z"), null)))
                .isEqualTo("{\"at\":\"2026-11-16T07:15:00.000Z\",\"closedAt\":null}");
        assertThat(json.writeValueAsString(new Answer(Instant.parse("2026-11-16T07:15:00.123456789Z"),
                Instant.parse("1999-01-02T03:04:05.6Z"))))
                .isEqualTo("{\"at\":\"2026-11-16T07:15:00.123Z\",\"closedAt\":\"1999-01-02T03:04:05.600Z\"}");
    }

    @Test
    void theFormatMatchesTheUploadsReceivedAt() {
        Instant at = Instant.parse("2026-11-18T09:30:01.002Z");

        assertThat(ApiJson.INSTANT.format(at)).isEqualTo("2026-11-18T09:30:01.002Z");
        assertThat(json.writeValueAsString(Map.of("at", at))).isEqualTo("{\"at\":\"2026-11-18T09:30:01.002Z\"}");
    }

    @Test
    void errorAnswersAreTheirOwnShape() {
        assertThat(json.writeValueAsString(new ApiError(new ApiError.Body("not_found", "nothing is here"))))
                .isEqualTo("{\"error\":{\"code\":\"not_found\",\"message\":\"nothing is here\"}}");
    }
}
