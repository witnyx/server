package com.witnyx.cloud.ledger;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.support.CronExpression;

import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;

/**
 * {@code witnyx.ledger}: when the ledger jobs run (ruling 33) and which deploy environments count as
 * production (ruling 19). The per-source keys under it belong to their snapshotters. Invalid values stop the
 * application at start-up.
 *
 * @param enabled                false turns off both jobs
 * @param buildCron              when the builder runs: a Spring cron expression evaluated in UTC, or {@code -} to
 *                               disable the schedule
 * @param snapshotCron           when the snapshotters run, then one build; the same rules
 * @param staleAfter             how long a run may take before a run skipped because of it is logged as an error
 *                               rather than a warning; more than zero
 * @param productionEnvironments the environment names whose latest {@code deploy} is in production; at least one,
 *                               each matching the upload contract's {@code [a-z0-9][a-z0-9-]{0,31}}
 */
@ConfigurationProperties("witnyx.ledger")
public record LedgerProperties(
        boolean enabled,
        String buildCron,
        String snapshotCron,
        Duration staleAfter,
        List<String> productionEnvironments) {

    private static final Pattern ENVIRONMENT = Pattern.compile("[a-z0-9][a-z0-9-]{0,31}");

    public LedgerProperties {
        checkCron(buildCron, "build-cron");
        checkCron(snapshotCron, "snapshot-cron");
        if (staleAfter == null || staleAfter.isNegative() || staleAfter.isZero()) {
            throw new IllegalArgumentException("witnyx.ledger.stale-after must be more than zero");
        }
        if (productionEnvironments == null || productionEnvironments.isEmpty()) {
            throw new IllegalArgumentException(
                    "witnyx.ledger.production-environments must name at least one environment");
        }
        for (String environment : productionEnvironments) {
            if (environment == null || !ENVIRONMENT.matcher(environment).matches()) {
                throw new IllegalArgumentException(
                        "witnyx.ledger.production-environments: each must match [a-z0-9][a-z0-9-]{0,31}");
            }
        }
        productionEnvironments = List.copyOf(productionEnvironments);
    }

    private static void checkCron(String cron, String key) {
        if (cron == null || !(cron.equals(Scheduled.CRON_DISABLED) || CronExpression.isValidExpression(cron))) {
            throw new IllegalArgumentException(
                    "witnyx.ledger." + key + " must be a cron expression, or - to disable the schedule");
        }
    }
}
