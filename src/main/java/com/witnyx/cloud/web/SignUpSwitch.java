package com.witnyx.cloud.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.Locale;

/**
 * Whether sign-up is on (plan M7, ruling M7-4), decided once, as the application starts: {@code witnyx.signup.enabled}
 * is true, the web is on and passes its own check, the website's address is set (the page links the two documents on
 * it), and both versions pass {@link SignUpProperties#check()}. A setting that fails turns sign-up off, not the web or
 * the service: one error line names the setting, never its value, and the sign-in then refuses an account it does
 * not know, as it does with sign-up off.
 */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class SignUpSwitch {

    /** The beta terms' page on the website. */
    static final String TERMS_PAGE = "beta-terms.html";

    /** The processing agreement's page on the website, as {@link LegalPages} names it. */
    static final String DPA_PAGE = "processing-agreement.html";

    private static final Logger log = LoggerFactory.getLogger(SignUpSwitch.class);

    private final SignUpProperties properties;
    private final WebProperties web;
    private final boolean on;

    public SignUpSwitch(SignUpProperties properties, WebProperties web) {
        this.properties = properties;
        this.web = web;
        this.on = decide(properties, web);
    }

    /** True while sign-up is on. */
    public boolean on() {
        return on;
    }

    /** The settings: the caps and the versions. */
    public SignUpProperties properties() {
        return properties;
    }

    /** The beta terms' address on the website; only while sign-up is on. */
    URI termsUrl() {
        return page(TERMS_PAGE);
    }

    /** The processing agreement's address on the website; only while sign-up is on. */
    URI dpaUrl() {
        return page(DPA_PAGE);
    }

    private URI page(String name) {
        if (!on || web.websiteUrl() == null) {
            throw new IllegalStateException("sign-up is off");
        }
        URI site = web.websiteUrl();
        return URI.create(site.getScheme().toLowerCase(Locale.ROOT) + "://" + site.getRawAuthority() + "/" + name);
    }

    static boolean decide(SignUpProperties properties, WebProperties web) {
        if (!properties.enabled()) {
            return false;
        }
        if (!web.enabled()) {
            log.error("sign-up: witnyx.signup.enabled is true while the web is off; sign-up stays off");
            return false;
        }
        try {
            web.check();
        } catch (IllegalStateException refused) {
            // WebSecurity has written the line that names the setting; sign-up is off with the web.
            return false;
        }
        if (web.websiteUrl() == null) {
            log.error("sign-up: witnyx.web.website-url must be set when witnyx.signup.enabled is true; "
                    + "sign-up stays off until the setting is corrected and the service restarted");
            return false;
        }
        try {
            properties.check();
            return true;
        } catch (IllegalStateException refused) {
            log.error("sign-up: {}; sign-up stays off until the setting is corrected and the service restarted",
                    refused.getMessage());
            return false;
        }
    }
}
