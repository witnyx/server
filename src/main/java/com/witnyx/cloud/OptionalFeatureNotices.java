package com.witnyx.cloud;

import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.history.GithubProperties;
import com.witnyx.cloud.ledger.nvd.NvdProperties;
import com.witnyx.cloud.web.WebProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.Objects;

/**
 * Spec section 7, nothing stops silently, for what a fresh install leaves off (plan M9d, Decision 5): once at
 * start-up it says that the web app and alert emails are off, that the anchor has no primary timestamp provider
 * (a warning, since evidence waits), and that the ledger has no GitHub token and no NVD API key (information,
 * since those are choices). It says nothing for what is on, nothing about the ledger or the anchor while they are
 * switched off ({@link DisabledJobWarnings} warns then), nothing in the one-shot migrate and admin services, and
 * never a value. {@code WebProperties.enabled()} is the switch itself: a switch that is on with a failing setting
 * keeps {@code WebSecurity}'s error line, and this class adds nothing for it.
 */
@Component
public class OptionalFeatureNotices {

    private static final Logger LOG = LoggerFactory.getLogger(OptionalFeatureNotices.class);

    private final WebProperties web;
    private final AlertProperties alerts;
    private final AnchorProperties anchor;
    private final LedgerProperties ledger;
    private final GithubProperties github;
    private final NvdProperties nvd;
    private final Environment environment;

    public OptionalFeatureNotices(WebProperties web, AlertProperties alerts, AnchorProperties anchor,
                                  LedgerProperties ledger, GithubProperties github, NvdProperties nvd,
                                  Environment environment) {
        this.web = Objects.requireNonNull(web, "web");
        this.alerts = Objects.requireNonNull(alerts, "alerts");
        this.anchor = Objects.requireNonNull(anchor, "anchor");
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.github = Objects.requireNonNull(github, "github");
        this.nvd = Objects.requireNonNull(nvd, "nvd");
        this.environment = Objects.requireNonNull(environment, "environment");
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        if (CloudApplication.migrateOnly(environment) || CloudApplication.adminOnly(environment)) {
            return;
        }
        if (!web.enabled()) {
            LOG.info("web: off (witnyx.web.enabled is false); every address but the upload, the acknowledge links "
                    + "and the health check answers 404");
        }
        if (!alerts.enabled()) {
            LOG.info("alerts: off (witnyx.alerts.enabled is false); no alert email goes out");
        }
        if (anchor.enabled() && anchor.providers().stream().noneMatch(AnchorProperties.Provider::isPrimary)) {
            LOG.warn("anchor: no primary timestamp provider configured");
        }
        if (ledger.enabled()) {
            if (!github.hasToken()) {
                LOG.info("ledger: no GitHub token (WITNYX_GITHUB_TOKEN); the history imports stay under GitHub's "
                        + "60 requests an hour and take days");
            }
            if (nvd.apiKey().isEmpty()) {
                LOG.info("ledger: no NVD API key (WITNYX_NVD_API_KEY); NVD is asked once every {} seconds",
                        seconds(nvd.intervalWithoutKey()));
            }
        }
    }

    /** Whole and fractional seconds without trailing zeros: 6.5 for PT6.5S, 6 for PT6S, never a truncated 6. */
    private static String seconds(Duration duration) {
        return BigDecimal.valueOf(duration.getSeconds())
                .add(BigDecimal.valueOf(duration.getNano(), 9))
                .stripTrailingZeros().toPlainString();
    }
}
