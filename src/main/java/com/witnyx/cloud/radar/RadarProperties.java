package com.witnyx.cloud.radar;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.support.CronExpression;

import java.time.Duration;

/**
 * {@code witnyx.radar}: when the radar job runs (plan C3, rulings 3 and 16). Which deploy environments count
 * as production comes from {@code witnyx.ledger.production-environments} (ruling 1), and the alert settings
 * from {@code witnyx.alerts}. Invalid values stop the application at start-up.
 *
 * @param enabled    false turns off the job: no remediation, matching or alert run
 * @param cron       when the job runs: a Spring cron expression evaluated in UTC, or {@code -} to disable the schedule
 * @param staleAfter how long a run may take before a run skipped because of it is logged as an error rather than a
 *                   warning; more than zero
 */
@ConfigurationProperties("witnyx.radar")
public record RadarProperties(boolean enabled, String cron, Duration staleAfter) {

    public RadarProperties {
        if (cron == null || !(cron.equals(Scheduled.CRON_DISABLED) || CronExpression.isValidExpression(cron))) {
            throw new IllegalArgumentException(
                    "witnyx.radar.cron must be a cron expression, or - to disable the schedule");
        }
        if (staleAfter == null || staleAfter.isNegative() || staleAfter.isZero()) {
            throw new IllegalArgumentException("witnyx.radar.stale-after must be more than zero");
        }
    }
}
