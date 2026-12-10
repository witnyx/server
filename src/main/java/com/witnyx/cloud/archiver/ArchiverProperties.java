package com.witnyx.cloud.archiver;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.support.CronExpression;

import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * {@code witnyx.archiver}: when the archiver runs and what it fetches (spec section 6.3, rulings 2 and 12).
 * Invalid values stop the application at startup.
 *
 * @param enabled    false turns off both the schedule and the startup run
 * @param runOnStart also run once when the application is ready
 * @param cron       a Spring cron expression evaluated in UTC, or {@code -} to disable the schedule
 * @param staleAfter how long a run may take before a run skipped because of it is logged as an error rather than
 *                   a warning (a little under one schedule period by default); more than zero
 * @param attempts   tries per source and run, at least 1
 * @param retryDelay the wait between tries, zero or more
 * @param userAgent  the {@code User-Agent} of every request, not blank
 * @param sources    the sources in the order they are fetched; IDs are unique; missing means none
 */
@ConfigurationProperties("witnyx.archiver")
public record ArchiverProperties(
        boolean enabled,
        boolean runOnStart,
        String cron,
        Duration staleAfter,
        int attempts,
        Duration retryDelay,
        String userAgent,
        List<SourceDefinition> sources) {

    public ArchiverProperties {
        if (cron == null || !(cron.equals(Scheduled.CRON_DISABLED) || CronExpression.isValidExpression(cron))) {
            throw new IllegalArgumentException(
                    "witnyx.archiver.cron must be a cron expression, or - to disable the schedule");
        }
        if (attempts < 1) {
            throw new IllegalArgumentException("witnyx.archiver.attempts must be at least 1");
        }
        if (retryDelay == null || retryDelay.isNegative()) {
            throw new IllegalArgumentException("witnyx.archiver.retry-delay must be zero or more");
        }
        if (userAgent == null || userAgent.isBlank()) {
            throw new IllegalArgumentException("witnyx.archiver.user-agent must not be blank");
        }
        if (staleAfter == null || staleAfter.isNegative() || staleAfter.isZero()) {
            throw new IllegalArgumentException("witnyx.archiver.stale-after must be more than zero");
        }
        sources = sources == null ? List.of() : List.copyOf(sources);
        Set<String> ids = new HashSet<>();
        for (SourceDefinition source : sources) {
            if (!ids.add(source.id())) {
                throw new IllegalArgumentException("witnyx.archiver.sources: duplicate id " + source.id());
            }
        }
    }
}
