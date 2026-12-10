package com.witnyx.cloud.anchor;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Runs the anchor on {@code witnyx.anchor.cron} (hourly at twenty past by default, spec section 6.2) when
 * {@code witnyx.anchor.enabled} is true. If a run is still going when the next one starts, the second does
 * nothing: {@link AnchorService} refuses concurrent runs.
 */
@Component
public class AnchorJob {

    private final AnchorService service;
    private final AnchorProperties properties;

    public AnchorJob(AnchorService service, AnchorProperties properties) {
        this.service = service;
        this.properties = properties;
    }

    @Scheduled(cron = "${witnyx.anchor.cron}", zone = "UTC")
    public void run() {
        if (properties.enabled()) {
            service.anchorPending();
        }
    }
}
