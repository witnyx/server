package com.witnyx.cloud.alert;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * {@code witnyx.alerts}: the alert emails and their signed acknowledge links (rulings 10 to 12). Invalid values
 * stop the application at start-up. No message and no {@link #toString()} ever shows the key or any other value.
 *
 * @param enabled              false turns alerts off; then only the three limits below are checked
 * @param from                 the sender address: one address of at most 254 characters (checked when enabled)
 * @param ackBaseUrl           where the acknowledge endpoint is reached: an absolute {@code https} URL, or
 *                             {@code http} to a loopback host, without user info, query or fragment (checked when
 *                             enabled)
 * @param ackKey               the key that signs acknowledge links: base64 of at least 32 bytes (checked when
 *                             enabled); empty means none
 * @param ackValidFor          how long a link is valid from sending; 1 second to 365 days
 * @param maxAttempts          sends tried per finding, recipient and reason, 1 to 1000
 * @param maxFindingsPerMessage findings in one email, 1 to 500
 */
@ConfigurationProperties("witnyx.alerts")
public record AlertProperties(
        boolean enabled,
        String from,
        URI ackBaseUrl,
        String ackKey,
        Duration ackValidFor,
        int maxAttempts,
        int maxFindingsPerMessage) {

    /** The shortest key allowed, in bytes. */
    public static final int MIN_KEY_BYTES = 32;

    private static final Duration MIN_VALID_FOR = Duration.ofSeconds(1);
    private static final Duration MAX_VALID_FOR = Duration.ofDays(365);
    private static final Pattern ADDRESS = Pattern.compile("[^\\s@]+@[^\\s@]+");
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");

    public AlertProperties {
        from = from == null ? "" : from;
        ackKey = ackKey == null ? "" : ackKey;
        if (ackValidFor == null || ackValidFor.compareTo(MIN_VALID_FOR) < 0
                || ackValidFor.compareTo(MAX_VALID_FOR) > 0) {
            throw new IllegalArgumentException("witnyx.alerts.ack-valid-for must be 1 second to 365 days");
        }
        if (maxAttempts < 1 || maxAttempts > 1000) {
            throw new IllegalArgumentException("witnyx.alerts.max-attempts must be 1 to 1000");
        }
        if (maxFindingsPerMessage < 1 || maxFindingsPerMessage > 500) {
            throw new IllegalArgumentException("witnyx.alerts.max-findings-per-message must be 1 to 500");
        }
        if (enabled) {
            if (!isOneAddress(from)) {
                throw new IllegalArgumentException(
                        "witnyx.alerts.from must be one email address of at most 254 characters");
            }
            if (!isAcceptableBase(ackBaseUrl)) {
                throw new IllegalArgumentException("witnyx.alerts.ack-base-url must be an absolute https URL "
                        + "(or http to a loopback host) without user info, query or fragment");
            }
            if (decodeKey(ackKey) == null) {
                throw new IllegalArgumentException(
                        "witnyx.alerts.ack-key must be base64 text that decodes to at least 32 bytes");
            }
        }
    }

    /**
     * The key's bytes: a new array on every call.
     *
     * @throws IllegalStateException when alerts are disabled or no key is set
     */
    public byte[] ackKeyBytes() {
        byte[] key = enabled ? decodeKey(ackKey) : null;
        if (key == null) {
            throw new IllegalStateException("witnyx.alerts has no acknowledge key");
        }
        return key;
    }

    /** The record's fields, with {@code (set)} or {@code (none)} in place of the key. */
    @Override
    public String toString() {
        return "AlertProperties[enabled=" + enabled + ", from=" + from + ", ackBaseUrl=" + ackBaseUrl
                + ", ackKey=" + (ackKey.isEmpty() ? "(none)" : "(set)") + ", ackValidFor=" + ackValidFor
                + ", maxAttempts=" + maxAttempts + ", maxFindingsPerMessage=" + maxFindingsPerMessage + "]";
    }

    /**
     * True when {@code text} is one email address: at most 254 characters, one {@code local@domain} with no white
     * space, and no control or separator character. The one rule for every address a setting holds.
     */
    public static boolean isOneAddress(String text) {
        return text != null && text.length() <= 254 && ADDRESS.matcher(text).matches()
                && !hasControlOrSeparator(text);
    }

    /** True for an ISO control character (C0, DEL, C1) or the line or paragraph separator. */
    private static boolean hasControlOrSeparator(String text) {
        return text.chars().anyMatch(c -> Character.isISOControl(c) || c == (char) 0x2028 || c == (char) 0x2029);
    }

    private static byte[] decodeKey(String text) {
        try {
            byte[] key = Base64.getDecoder().decode(text);
            return key.length >= MIN_KEY_BYTES ? key : null;
        } catch (IllegalArgumentException notBase64) {
            return null;
        }
    }

    private static boolean isAcceptableBase(URI base) {
        if (base == null || !base.isAbsolute() || base.getHost() == null || base.getRawUserInfo() != null
                || base.getRawQuery() != null || base.getRawFragment() != null) {
            return false;
        }
        String scheme = base.getScheme().toLowerCase(Locale.ROOT);
        return scheme.equals("https")
                || (scheme.equals("http") && LOOPBACK_HOSTS.contains(base.getHost().toLowerCase(Locale.ROOT)));
    }
}
