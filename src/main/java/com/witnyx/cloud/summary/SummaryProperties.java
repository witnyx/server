package com.witnyx.cloud.summary;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.support.CronExpression;

/**
 * {@code witnyx.summary}: when the monthly summary goes out by email (plan C5B2, rulings 3, 8 and 9, amendment
 * A16). The summary is sent only while {@code witnyx.alerts.enabled} is true too: it goes out from the alerts'
 * sender address, through the mail settings that only the alerts' switch checks. Invalid values stop the
 * application at start-up.
 *
 * @param enabled  false turns the job off: no summary is sent
 * @param cron     when the job runs: a Spring cron expression evaluated in UTC, or {@code -} to disable the schedule.
 *                 It may fire more than once a day; each person is still tried at most once a UTC day.
 * @param sendDays on which days of a month a run sends the previous month's summary: days 1 to {@code sendDays},
 *                 from 1 to 28, so the window fits every month
 */
@ConfigurationProperties("witnyx.summary")
public record SummaryProperties(boolean enabled, String cron, int sendDays) {

    /** The most days a month's window can have: every month has a 28th day. */
    public static final int MAX_SEND_DAYS = 28;

    public SummaryProperties {
        if (cron == null || !(cron.equals(Scheduled.CRON_DISABLED) || CronExpression.isValidExpression(cron))) {
            throw new IllegalArgumentException(
                    "witnyx.summary.cron must be a cron expression, or - to disable the schedule");
        }
        if (sendDays < 1 || sendDays > MAX_SEND_DAYS) {
            throw new IllegalArgumentException("witnyx.summary.send-days must be from 1 to 28");
        }
    }
}
