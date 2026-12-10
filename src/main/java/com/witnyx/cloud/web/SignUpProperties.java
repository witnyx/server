package com.witnyx.cloud.web;

import com.witnyx.cloud.alert.AlertProperties;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.regex.Pattern;

/**
 * {@code witnyx.signup}: self-service sign-up for the beta (plan M7; clean-slate spec section 8.4). Off by
 * default: then the sign-in, the web app and the API answer exactly as before. The two caps are read at each sign-up,
 * and changing either needs only a new setting and a restart, never a release. A cap below 0 stops the application at
 * start-up; 0 lets no one sign up. While sign-up is on, {@link SignUpSwitch} runs {@link #check()} as the application
 * starts: a version that fails it turns sign-up off, not the web or the service.
 *
 * @param enabled       true offers a workspace to a verified sign-in that no link and no invitation knows
 * @param maxWorkspaces the most tenants that may exist when a sign-up makes one, the owner's own included
 * @param maxPerDay     the most sign-ups in any 24 hours
 * @param termsVersion  the version of the beta terms the page asks the person to accept, as the website's page names
 *                      it: 1 to 40 letters, digits, dots, hyphens or underscores, starting with a letter or digit
 * @param dpaVersion    the version of the processing agreement, in the same form
 * @param notifyTo      where the notice about each sign-up goes: one email address of at most 254 characters, or
 *                      empty for no notice (the default)
 */
@ConfigurationProperties("witnyx.signup")
public record SignUpProperties(boolean enabled, int maxWorkspaces, int maxPerDay, String termsVersion,
                               String dpaVersion, String notifyTo) {

    /** A version as {@code document_acceptances} keeps it (V12's {@code document_acceptances_version_shape}). */
    static final Pattern VERSION = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,39}");

    private static final String VERSION_RULE = " must be 1 to 40 letters, digits, dots, hyphens or underscores, "
            + "starting with a letter or digit, when witnyx.signup.enabled is true";

    public SignUpProperties {
        termsVersion = termsVersion == null ? "" : termsVersion;
        dpaVersion = dpaVersion == null ? "" : dpaVersion;
        notifyTo = notifyTo == null ? "" : notifyTo;
        if (maxWorkspaces < 0) {
            throw new IllegalArgumentException("witnyx.signup.max-workspaces must be 0 or more");
        }
        if (maxPerDay < 0) {
            throw new IllegalArgumentException("witnyx.signup.max-per-day must be 0 or more");
        }
    }

    /**
     * Refuses versions the page cannot name. Does nothing while sign-up is off. The messages name the setting, never
     * its value.
     *
     * @throws IllegalStateException naming the first setting that is not allowed
     */
    public void check() {
        if (!enabled) {
            return;
        }
        if (!VERSION.matcher(termsVersion).matches()) {
            throw new IllegalStateException("witnyx.signup.terms-version" + VERSION_RULE);
        }
        if (!VERSION.matcher(dpaVersion).matches()) {
            throw new IllegalStateException("witnyx.signup.dpa-version" + VERSION_RULE);
        }
        if (!notifyTo.isEmpty() && !AlertProperties.isOneAddress(notifyTo)) {
            throw new IllegalStateException(
                    "witnyx.signup.notify-to must be one email address of at most 254 characters");
        }
    }
}
