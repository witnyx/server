package com.witnyx.cloud.web;

import com.witnyx.cloud.dossier.HistoryTooLargeException;
import com.witnyx.cloud.tenant.LimitReachedException;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The two refusals of plan M9d that an operator needs to see in the log (review of the scan): {@code 503
 * history_too_large} and {@code 409 limit_reached}. Each has its own paced line (plan C5B1, amendment A29): at most
 * one a minute with the count since the last, the tenant's id and numbers only.
 */
@ExtendWith(OutputCaptureExtension.class)
class ApiErrorsRefusalLogTest {

    private static final UUID TENANT = UUID.fromString("5d2b0c1e-7f3a-4c58-9e10-0a4b6c8d2e44");
    private static final String HISTORY = "web: the history of tenant " + TENANT + " has 120001 entries, more than "
            + "witnyx.limits.max-history-entries (100000); requests answered 503 history_too_large since the last "
            + "such line: ";
    private static final String LIMIT = "web: tenant " + TENANT + " has 100 of the 100 its limit allows "
            + "(witnyx.limits.services-per-tenant); requests answered 409 limit_reached since the last such line: ";

    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-16T07:15:00Z"));
    private final ApiErrors errors = new ApiErrors(JsonMapper.builder().build(), clock);

    private static List<String> lines(CapturedOutput output, int from, String start) {
        return output.getAll().substring(from).lines()
                .filter(line -> line.contains(start))
                .map(line -> line.substring(line.indexOf(start)))
                .toList();
    }

    private void tooLarge() {
        errors.historyTooLarge(new HistoryTooLargeException(TENANT, 120_001, 100_000));
    }

    private void limitReached() {
        errors.limitReached(new LimitReachedException("this workspace has reached its limit of 100 services",
                "witnyx.limits.services-per-tenant", TENANT, 100, 100));
    }

    @Test
    void aHistoryTooLargeIsLoggedAtMostOnceAMinuteWithItsCount(CapturedOutput output) {
        int before = output.getAll().length();
        tooLarge();
        tooLarge();
        tooLarge();
        assertThat(lines(output, before, "web: the history of tenant")).containsExactly(HISTORY + "1");

        clock.advance(Duration.ofMinutes(1));
        tooLarge();

        assertThat(lines(output, before, "web: the history of tenant")).containsExactly(HISTORY + "1", HISTORY + "3");
        assertThat(output.getAll().substring(before)).contains(" WARN ");
    }

    @Test
    void aLimitReachedIsLoggedAtMostOnceAMinuteWithItsCount(CapturedOutput output) {
        int before = output.getAll().length();
        limitReached();
        limitReached();
        limitReached();
        assertThat(lines(output, before, "web: tenant ")).containsExactly(LIMIT + "1");

        clock.advance(Duration.ofMinutes(1));
        limitReached();

        assertThat(lines(output, before, "web: tenant ")).containsExactly(LIMIT + "1", LIMIT + "3");
        assertThat(output.getAll().substring(before)).contains(" WARN ");
    }

    /** Each refusal has a pacer of its own: one kind's line does not hold back the other's. */
    @Test
    void theTwoKindsAreSpacedApart(CapturedOutput output) {
        int before = output.getAll().length();

        tooLarge();
        limitReached();

        assertThat(lines(output, before, "web: the history of tenant")).containsExactly(HISTORY + "1");
        assertThat(lines(output, before, "web: tenant ")).containsExactly(LIMIT + "1");
    }

    @Test
    void theAnswersAreTheSameAsBeforeTheLog() {
        assertThat(errors.historyTooLarge(new HistoryTooLargeException(TENANT, 120_001, 100_000)).getBody())
                .isEqualTo(new ApiError(new ApiError.Body("history_too_large", ApiErrorCode.HISTORY_TOO_LARGE
                        .message())));
        assertThat(errors.limitReached(new LimitReachedException("this workspace has reached its limit of 100 "
                + "services", "witnyx.limits.services-per-tenant", TENANT, 100, 100)).getBody())
                .isEqualTo(new ApiError(new ApiError.Body("limit_reached",
                        "this workspace has reached its limit of 100 services")));
    }

    /**
     * The exception's message, which the answer carries, may hold a name or a body; the line holds ids and numbers
     * only.
     */
    @Test
    void theLinesHoldIdsAndNumbersOnly(CapturedOutput output) {
        int before = output.getAll().length();
        String message = "Acme's shop-api reached its limit, body {\"purl\":\"pkg:maven/acme/secret@1\"}";

        errors.limitReached(new LimitReachedException(message, "witnyx.limits.services-per-tenant", TENANT, 100, 100));

        assertThat(lines(output, before, "web: tenant ")).containsExactly(LIMIT + "1");
        assertThat(output.getAll().substring(before)).doesNotContain("Acme").doesNotContain("shop-api")
                .doesNotContain("pkg:").doesNotContain("secret");
    }
}
