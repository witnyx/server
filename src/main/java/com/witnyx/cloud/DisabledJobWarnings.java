package com.witnyx.cloud;

import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.archiver.ArchiverProperties;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.radar.RadarProperties;
import com.witnyx.cloud.summary.SummaryProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.util.Objects;

/**
 * Spec section 7, nothing stops silently: a job turned off by configuration says so once at start-up, as a warning,
 * so an archive, anchor, ledger or radar gap is never a surprise. The monthly summary is off by default, like
 * alerts, and says nothing then; but turned on while alerts are off, it would send nothing, so it says that once
 * (plan C5B2, ruling 9). The one-shot migrate and admin services turn every job off by design and say nothing.
 */
@Component
public class DisabledJobWarnings {

    private static final Logger LOG = LoggerFactory.getLogger(DisabledJobWarnings.class);

    private final ArchiverProperties archiver;
    private final AnchorProperties anchor;
    private final LedgerProperties ledger;
    private final RadarProperties radar;
    private final SummaryProperties summary;
    private final AlertProperties alerts;
    private final Environment environment;

    public DisabledJobWarnings(ArchiverProperties archiver, AnchorProperties anchor, LedgerProperties ledger,
                               RadarProperties radar, SummaryProperties summary, AlertProperties alerts,
                               Environment environment) {
        this.archiver = Objects.requireNonNull(archiver, "archiver");
        this.anchor = Objects.requireNonNull(anchor, "anchor");
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.radar = Objects.requireNonNull(radar, "radar");
        this.summary = Objects.requireNonNull(summary, "summary");
        this.alerts = Objects.requireNonNull(alerts, "alerts");
        this.environment = Objects.requireNonNull(environment, "environment");
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        if (CloudApplication.migrateOnly(environment) || CloudApplication.adminOnly(environment)) {
            return;
        }
        if (!archiver.enabled()) {
            LOG.warn("archiver: disabled by configuration");
        }
        if (!anchor.enabled()) {
            LOG.warn("anchor: disabled by configuration");
        }
        if (!ledger.enabled()) {
            LOG.warn("ledger: disabled by configuration");
        }
        if (!radar.enabled()) {
            LOG.warn("radar: disabled by configuration");
        }
        if (summary.enabled() && !alerts.enabled()) {
            LOG.warn("summary: no summary goes out while witnyx.alerts.enabled is false");
        }
    }
}
