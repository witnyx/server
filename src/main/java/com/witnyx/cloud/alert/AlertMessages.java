package com.witnyx.cloud.alert;

import com.witnyx.core.report.TerminalText;

import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The text of an alert email (ruling 11): plain text, one block per finding. In the email of open findings each block
 * has its own acknowledge link; in the email of acknowledged findings none has.
 *
 * <p>The subject is fixed text with a count and holds nothing from a customer. In the body, the service name, the
 * environment and the vulnerability identifiers already match fixed patterns (the database checks them). The package
 * URL comes from the customer's SBOM, so it passes {@link TerminalText#safe} and is cut to 200 characters: it can
 * never start a new line or hide text. An exploited date is always shown as a calendar date (UTC), since it may come
 * from a day-precision KEV {@code dateAdded}. Lines stay under 78 characters where the content allows; a package URL
 * or a link is never broken. The closing paragraph says what the email is and claims nothing more.
 */
public final class AlertMessages {

    /** Identifiers shown per finding; the rest are counted. */
    static final int MAX_IDS_SHOWN = 5;
    /** Characters (code points) of a package URL shown, after it is made safe. */
    static final int MAX_PURL_CHARS = 200;
    /** The longest line the text wraps to, where it can. */
    static final int WIDTH = 76;

    private static final String INDENT = "  ";
    private static final Set<String> REASONS = Set.of(AlertDispatcher.NEW, AlertDispatcher.EXPLOITED);
    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("uuuu-MM-dd").withZone(ZoneOffset.UTC);
    private static final String CLOSING = """
            Witnyx records this alert in your organisation's evidence log, with
            the time it was sent and the mail server's answer. Acknowledging a
            finding records who acknowledged it and when. You receive these alerts
            because your organisation named you as a recipient.
            """;

    private AlertMessages() {
    }

    /**
     * One finding in an email.
     *
     * @param reason          {@code new} or {@code exploited} (ruling 10)
     * @param serviceName     the service's name
     * @param environment     the production environment
     * @param ids             the finding's identifiers, sorted; at least one
     * @param exploitedAsOf   when it was first listed as exploited, or null
     * @param exploitedSource {@code cisa-kev} or {@code enisa-kev}, or null
     * @param purl            the package URL of the component it was found in, as stored
     * @param link            the finding's acknowledge link; null for an acknowledged finding
     * @param acknowledgedAt  when someone acknowledged the finding, for one that is acknowledged and now known
     *                        exploited; null for an open one. Exactly one of {@code link} and
     *                        {@code acknowledgedAt} is set, and {@code acknowledgedAt} needs the reason
     *                        {@code exploited}
     */
    public record Item(String reason, String serviceName, String environment, List<String> ids,
                       Instant exploitedAsOf, String exploitedSource, String purl, @Nullable String link,
                       @Nullable Instant acknowledgedAt) {

        public Item {
            if (!REASONS.contains(reason)) {
                throw new IllegalArgumentException("reason must be new or exploited");
            }
            Objects.requireNonNull(serviceName, "serviceName");
            Objects.requireNonNull(environment, "environment");
            ids = List.copyOf(ids);
            if (ids.isEmpty()) {
                throw new IllegalArgumentException("a finding has at least one identifier");
            }
            Objects.requireNonNull(purl, "purl");
            if ((link == null) == (acknowledgedAt == null)) {
                throw new IllegalArgumentException("an item has exactly one of a link and an acknowledgement time");
            }
            if (acknowledgedAt != null && !reason.equals(AlertDispatcher.EXPLOITED)) {
                throw new IllegalArgumentException("an acknowledged finding is alerted as exploited");
            }
        }
    }

    /** The subject: fixed text and the number of findings in the email. */
    public static String subject(int findings) {
        return findings == 1
                ? "Witnyx alert: 1 vulnerability finding to acknowledge"
                : "Witnyx alert: " + findings + " vulnerability findings to acknowledge";
    }

    /** The subject of the email about acknowledged findings: fixed text and the number of findings. */
    public static String acknowledgedSubject(int findings) {
        return findings == 1
                ? "Witnyx alert: 1 acknowledged finding is now known exploited"
                : "Witnyx alert: " + findings + " acknowledged findings are now known exploited";
    }

    /**
     * The body, with lines ending in a line feed. All items are open findings, or all are acknowledged ones.
     *
     * @param items   the findings in the email, in order; at least one
     * @param waiting the recipient's findings that did not fit and go in a later email
     */
    public static String body(List<Item> items, int waiting) {
        if (items.isEmpty()) {
            throw new IllegalArgumentException("an alert lists at least one finding");
        }
        int count = items.size();
        boolean acknowledged = items.getFirst().acknowledgedAt() != null;
        if (items.stream().anyMatch(item -> (item.acknowledgedAt() != null) != acknowledged)) {
            throw new IllegalArgumentException("an alert lists open findings or acknowledged ones, not both");
        }
        StringBuilder text = new StringBuilder();
        if (acknowledged) {
            text.append(count == 1
                    ? "This alert lists 1 vulnerability finding in the production deploys\n"
                            + "of your services that someone acknowledged earlier and that is now\n"
                            + "known exploited. It needs no new acknowledgement.\n"
                    : "This alert lists " + count + " vulnerability findings in the production deploys\n"
                            + "of your services that someone acknowledged earlier and that are now\n"
                            + "known exploited. They need no new acknowledgement.\n");
        } else {
            text.append(count == 1
                    ? "This alert lists 1 open vulnerability finding in the production\n"
                            + "deploys of your services that waits for acknowledgement.\n"
                    : "This alert lists " + count + " open vulnerability findings in the production\n"
                            + "deploys of your services that wait for acknowledgement.\n");
            text.append('\n')
                    .append("Each finding has its own link. The link opens a page that shows the\n")
                    .append("finding, and its button records your acknowledgement.\n");
        }
        for (int i = 0; i < count; i++) {
            Item item = items.get(i);
            text.append('\n')
                    .append("Finding ").append(i + 1).append(" of ").append(count).append('\n')
                    .append("Reason: ").append(item.reason().equals(AlertDispatcher.NEW)
                            ? "new finding" : "now known exploited").append('\n')
                    .append("Service: ").append(item.serviceName()).append('\n')
                    .append("Environment: ").append(item.environment()).append('\n');
            for (String line : wrap("Vulnerability: " + identifiers(item.ids()))) {
                text.append(line).append('\n');
            }
            text.append("Known exploited: ").append(exploited(item)).append('\n')
                    .append("Package: ").append(packageUrl(item.purl())).append('\n')
                    .append(acknowledged
                            ? "Acknowledged: " + DATE.format(item.acknowledgedAt())
                            : "Acknowledge: " + item.link())
                    .append('\n');
        }
        if (waiting > 0) {
            text.append('\n').append(waiting == 1
                    ? "1 more finding will follow in a later alert.\n"
                    : waiting + " more findings will follow in a later alert.\n");
        }
        return text.append('\n').append(CLOSING).toString();
    }

    /** At most five identifiers, then how many more there are: {@code A, B, C, D, E and 2 more}. */
    static String identifiers(List<String> ids) {
        int shown = Math.min(ids.size(), MAX_IDS_SHOWN);
        String listed = String.join(", ", ids.subList(0, shown));
        return shown == ids.size() ? listed : listed + " and " + (ids.size() - shown) + " more";
    }

    /** The package URL made safe ({@link TerminalText#safe}) and cut to 200 characters, marked when cut. */
    static String packageUrl(String purl) {
        String safe = TerminalText.safe(purl);
        if (safe.codePointCount(0, safe.length()) <= MAX_PURL_CHARS) {
            return safe;
        }
        return safe.substring(0, safe.offsetByCodePoints(0, MAX_PURL_CHARS)) + " (cut)";
    }

    private static String exploited(Item item) {
        return item.exploitedAsOf() == null
                ? "no"
                : "yes, since " + DATE.format(item.exploitedAsOf()) + " (" + item.exploitedSource() + ")";
    }

    /** Breaks {@code text} at spaces into lines of at most {@link #WIDTH} characters; a longer word stays whole. */
    static List<String> wrap(String text) {
        List<String> lines = new ArrayList<>();
        StringBuilder line = new StringBuilder();
        for (String word : text.split(" ")) {
            if (line.isEmpty()) {
                line.append(word);
            } else if (line.length() + 1 + word.length() > WIDTH) {
                lines.add(line.toString());
                line = new StringBuilder(INDENT).append(word);
            } else {
                line.append(' ').append(word);
            }
        }
        lines.add(line.toString());
        return lines;
    }
}
