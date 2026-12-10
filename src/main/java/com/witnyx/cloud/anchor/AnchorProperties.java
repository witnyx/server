package com.witnyx.cloud.anchor;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * {@code witnyx.anchor}: the hourly anchor job (spec section 6.2) and its timestamp providers (rulings 8 and
 * 9). The primary provider gets {@code attempts} tries, {@code retryDelay} apart; the fallbacks are asked only
 * once the oldest unanchored entry is at least {@code fallbackAfter} old. No provider is configured by default.
 * A run skipped because another has been going for longer than {@code staleAfter} (a little under one schedule
 * period by default) is logged as an error rather than a warning.
 */
@ConfigurationProperties("witnyx.anchor")
public record AnchorProperties(
        boolean enabled, String cron, Duration staleAfter, Duration fallbackAfter, int attempts,
        Duration retryDelay, List<Provider> providers) {

    private static final Pattern NAME = Pattern.compile("[a-z0-9-]{1,40}");

    /**
     * @throws IllegalArgumentException for fewer than one attempt, a missing or negative duration, a stale-after
     *                                  that is not more than zero, two primaries, a fallback without a primary, or
     *                                  a provider name used twice
     */
    public AnchorProperties {
        if (attempts < 1) {
            throw new IllegalArgumentException("witnyx.anchor.attempts must be at least 1");
        }
        requireNotNegative(fallbackAfter, "fallback-after");
        requireNotNegative(retryDelay, "retry-delay");
        if (staleAfter == null || staleAfter.isNegative() || staleAfter.isZero()) {
            throw new IllegalArgumentException("witnyx.anchor.stale-after must be more than zero");
        }
        providers = providers == null ? List.of() : List.copyOf(providers);
        Set<String> names = new HashSet<>();
        int primaries = 0;
        for (Provider provider : providers) {
            if (!names.add(provider.name())) {
                throw new IllegalArgumentException(
                        "witnyx.anchor.providers: the name " + provider.name() + " is used twice");
            }
            if (provider.isPrimary()) {
                primaries++;
            }
        }
        if (primaries > 1) {
            throw new IllegalArgumentException("witnyx.anchor.providers: at most one primary");
        }
        if (primaries == 0 && !providers.isEmpty()) {
            throw new IllegalArgumentException("witnyx.anchor.providers: a fallback needs a primary");
        }
    }

    private static void requireNotNegative(Duration duration, String key) {
        if (duration == null || duration.isNegative()) {
            throw new IllegalArgumentException("witnyx.anchor." + key + " must be set and not negative");
        }
    }

    /**
     * One RFC 3161 timestamp provider.
     *
     * @param name      1 to 40 of {@code [a-z0-9-]}; recorded with each anchor it makes
     * @param url       where timestamp queries are posted ({@code http} or {@code https})
     * @param qualified whether it is a qualified eIDAS timestamp provider; recorded with each anchor
     * @param role      {@code primary} or {@code fallback}
     * @param trustPem  a PEM file of one or more certificates the signer must chain to; required, since without
     *                  it a token could be checked only against the certificate it carries
     */
    public record Provider(String name, URI url, boolean qualified, String role, Path trustPem) {

        public static final String PRIMARY = "primary";
        public static final String FALLBACK = "fallback";

        public Provider {
            if (name == null || !NAME.matcher(name).matches()) {
                throw new IllegalArgumentException(
                        "witnyx.anchor.providers: a provider name is 1 to 40 of [a-z0-9-]");
            }
            if (url == null) {
                throw new IllegalArgumentException("witnyx.anchor.providers: provider " + name + " has no url");
            }
            if (!PRIMARY.equals(role) && !FALLBACK.equals(role)) {
                throw new IllegalArgumentException(
                        "witnyx.anchor.providers: the role of provider " + name + " is primary or fallback");
            }
            if (trustPem == null) {
                throw new IllegalArgumentException(
                        "witnyx.anchor.providers: provider " + name + " needs trust-pem");
            }
        }

        public boolean isPrimary() {
            return PRIMARY.equals(role);
        }
    }
}
