package com.witnyx.cloud.summary;

import com.witnyx.cloud.dossier.CoverageGap;
import com.witnyx.cloud.dossier.Dossier;
import com.witnyx.cloud.dossier.SourceCoverage;
import com.witnyx.cloud.summary.MonthlySummary.Findings;
import com.witnyx.cloud.summary.MonthlySummary.Place;
import com.witnyx.cloud.summary.MonthlySummary.PlaceCount;
import com.witnyx.cloud.summary.MonthlySummary.Response;
import com.witnyx.core.report.TerminalText;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.time.Duration;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.TextStyle;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * The text of a monthly summary email (plan C5B2, rulings 6 and 7, amendments A7, A10 and A12, review rulings R10
 * and R11): plain text, wrapped at 76 characters like an alert ({@code AlertMessages}). Every month the text speaks
 * of is named, never "this month", since the email arrives in the next one.
 *
 * <p>The subject is fixed text and the month in English, and holds nothing from a customer. In the body, the
 * tenant's, services' and environments' names pass {@link TerminalText#safe} and are cut to 100 characters (code
 * points), so they can never start a new line or hide text, and a line that holds one continues indented, so it can
 * never look like one of the closing links. Each list shows at most 50 services and environments and counts the
 * rest. The body holds no person's name and no email address. It carries the dossier's fixed statement
 * ({@link Dossier#STATEMENT}) word for word, says why the person gets it and how to stop it, and links to the web app
 * and the privacy notice only when the caller passes their addresses. It claims nothing beyond what the record shows.
 */
public final class SummaryText {

    /** The longest line the text wraps to, where it can. */
    static final int WIDTH = 76;
    /** Characters (code points) of a name shown, after it is made safe. */
    static final int MAX_NAME_CHARS = 100;
    /** Services and environments listed per section; the rest are counted. */
    static final int MAX_PLACES = 50;

    private static final String CUT = " (cut)";
    private static final String ITEM = "  ";
    private static final String ITEM_CONTINUED = "    ";
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm 'UTC'", Locale.ROOT).withZone(ZoneOffset.UTC);
    private static final List<String> GAP_KINDS = List.of("missed", "unavailable", "partial", "invalid");
    private static final String PARTIAL = "partial";

    private SummaryText() {
    }

    /** The subject: fixed text and the month, such as {@code Witnyx monthly summary: November 2026}. */
    public static String subject(YearMonth month) {
        return "Witnyx monthly summary: " + month(month);
    }

    /**
     * The body, with lines ending in a line feed.
     *
     * @param webApp        the web app's address, or null when the web app is off or its settings are refused
     * @param privacyNotice the privacy notice's {@code /legal/privacy} address, or null when there is no web app or no
     *                      website address
     */
    public static String body(MonthlySummary summary, @Nullable URI webApp, @Nullable URI privacyNotice) {
        Objects.requireNonNull(summary, "summary");
        String month = month(summary.month());
        StringBuilder text = new StringBuilder();
        line(text, "", ITEM, "Witnyx monthly summary: " + month);
        line(text, "", ITEM, "Organisation: " + outside(summary.tenantName()));
        text.append('\n');
        line(text, "", "", "This summary counts what Witnyx recorded in your organisation's evidence log "
                + "from " + TIME.format(summary.from()) + " up to " + TIME.format(summary.to()) + ". The numbers "
                + "are as the log stood at " + TIME.format(summary.madeAt()) + ", when the summary was made.");

        places(text, "Deploys recorded: ", summary.deploys());
        places(text, "Releases recorded: ", summary.releases());

        Findings findings = summary.findings();
        section(text, "Findings");
        text.append("Opened: ").append(findings.opened()).append('\n')
                .append("Closed as fixed: ").append(findings.fixed()).append('\n')
                .append("Closed as removed: ").append(findings.removed()).append('\n')
                .append("Closed as not applicable: ").append(findings.notApplicable()).append('\n')
                .append("Marked not affected: ").append(findings.notAffected()).append('\n')
                .append("Open at the end of the period: ").append(findings.open()).append(", of which ")
                .append(findings.openKnownExploited()).append(" known exploited\n");
        line(text, "", "", "Each number counts findings. A finding is closed when the deploy that closed it "
                + "was recorded. Not applicable: that deploy still ran the version the finding was opened on, "
                + "which the ledger no longer read as affected. Known exploited: the finding was opened as "
                + "exploited, or cisa-kev or enisa-kev listed it as exploited before the end of the period, as the "
                + "ledger stood when the summary was made.");

        Response response = summary.response();
        section(text, "Response");
        text.append("Alert emails accepted by the mail server: ").append(response.alertsAccepted()).append('\n')
                .append("Acknowledgements recorded: ").append(response.acknowledgements()).append('\n');
        Duration median = response.medianTimeToFix();
        if (median == null) {
            // the closed findings it leaves out are those marked not affected (review ruling R10) and those closed
            // as not applicable, which were never fixed
            if (findings.fixed() + findings.removed() + findings.notApplicable() == 0) {
                text.append("Median time to fix: no finding was closed in ").append(month).append('\n');
            } else {
                line(text, "", ITEM, "Median time to fix: none, as each finding closed was marked not affected"
                        + (findings.notApplicable() == 0 ? "" : " or closed as not applicable"));
            }
        } else {
            line(text, "", ITEM, "Median time to fix: " + duration(median) + ", from "
                    + count(response.closed(), "finding", "findings") + " closed");
            line(text, "", "", "The time to fix runs from the first accepted alert email ("
                    + count(response.fromAlert(), "finding", "findings") + "), or from the opening when no alert "
                    + "email was accepted (" + count(response.fromOpening(), "finding", "findings") + "), to the "
                    + "deploy that closed the finding. Findings marked not affected, and those closed as not "
                    + "applicable, are left out.");
        }

        places(text, "Failed uploads your CI reported: ", summary.uploadFailures());

        section(text, "Production environments without a deploy");
        line(text, "", "", "For each service with a deploy recorded by the end of the period, each production "
                + "environment with no deploy recorded in " + month + ". A release is not a deploy.");
        list(text, summary.withoutDeploy(), place -> name(place) + ": no deploy recorded in " + month);

        section(text, "Source coverage");
        line(text, "", "", "For each vulnerability source: its snapshots in the period that count, and its "
                + "gaps.");
        if (summary.coverage().isEmpty()) {
            text.append(ITEM).append("none recorded\n");
        }
        for (SourceCoverage coverage : summary.coverage()) {
            line(text, ITEM, ITEM_CONTINUED, coverage(coverage));
        }
        line(text, "", "", "A snapshot counts when it validated, fully or in part. missed (cisa-kev and "
                + "enisa-kev only): no snapshot that counts for longer than 8 hours. The other sources record a "
                + "run only on days they had something to ask, so a day without a run shows nothing either way. "
                + "unavailable: the source could not be read. partial: a run that failed some items or did not "
                + "ask some. invalid: a run whose snapshot did not validate.");

        text.append('\n');
        line(text, "", "", Dossier.STATEMENT);
        text.append('\n');
        line(text, "", "", "You receive this summary because you are on your organisation's list of "
                + "recipients for it. To stop it, turn off \"Email me the monthly summary\" on the home page of the "
                + "Witnyx web app, or ask the person who invited you to Witnyx.");
        if (webApp != null || privacyNotice != null) {
            text.append('\n');
        }
        if (webApp != null) {
            text.append("Web app: ").append(webApp.toASCIIString()).append('\n');
        }
        if (privacyNotice != null) {
            text.append("Privacy notice: ").append(privacyNotice.toASCIIString()).append('\n');
        }
        return text.toString();
    }

    /**
     * A duration in whole minutes, rounded down (ruling 6): {@code 2 d 4 h 10 min}, {@code 4 h 10 min} under a day,
     * {@code 10 min} under an hour, {@code 0 min}.
     *
     * @throws IllegalArgumentException for a negative duration
     */
    public static String duration(Duration d) {
        Objects.requireNonNull(d, "d");
        if (d.isNegative()) {
            throw new IllegalArgumentException("a duration must not be negative");
        }
        long minutes = d.toMinutes();
        long days = minutes / (24 * 60);
        long hours = minutes / 60 % 24;
        long rest = minutes % 60;
        if (days > 0) {
            return days + " d " + hours + " h " + rest + " min";
        }
        if (hours > 0) {
            return hours + " h " + rest + " min";
        }
        return rest + " min";
    }

    /** The month in English, such as {@code November 2026} (amendment A10). */
    static String month(YearMonth month) {
        return month.getMonth().getDisplayName(TextStyle.FULL, Locale.ENGLISH) + " " + month.getYear();
    }

    /** Customer text made safe ({@link TerminalText#safe}) and cut to 100 characters, marked when cut. */
    public static String outside(String text) {
        String safe = TerminalText.safe(text);
        if (safe.codePointCount(0, safe.length()) <= MAX_NAME_CHARS) {
            return safe;
        }
        return safe.substring(0, safe.offsetByCodePoints(0, MAX_NAME_CHARS)) + CUT;
    }

    private static void section(StringBuilder text, String heading) {
        text.append('\n').append(heading).append('\n');
    }

    /** A section headed by its total, then each place with its count. */
    private static void places(StringBuilder text, String heading, List<PlaceCount> counts) {
        int total = 0;
        for (PlaceCount count : counts) {
            total += count.count();
        }
        text.append('\n').append(heading).append(total).append('\n');
        list(text, counts, count -> name(count.place()) + ": " + count.count());
    }

    /** At most {@link #MAX_PLACES} items, one per line, then how many more there are. */
    private static <T> void list(StringBuilder text, List<T> items, Function<T, String> show) {
        if (items.isEmpty()) {
            text.append(ITEM).append("none\n");
            return;
        }
        int shown = Math.min(items.size(), MAX_PLACES);
        for (T item : items.subList(0, shown)) {
            line(text, ITEM, ITEM_CONTINUED, show.apply(item));
        }
        if (shown < items.size()) {
            text.append(ITEM).append("and ").append(items.size() - shown).append(" more\n");
        }
    }

    private static String name(Place place) {
        return outside(place.serviceName()) + ", " + outside(place.environment());
    }

    /** A source's snapshots in the period and its gaps by kind, partial ones with their counts (amendment A6). */
    private static String coverage(SourceCoverage coverage) {
        Map<String, Integer> kinds = new LinkedHashMap<>();
        for (String kind : GAP_KINDS) {
            kinds.put(kind, 0);
        }
        long failed = 0;
        long notAsked = 0;
        for (CoverageGap gap : coverage.gaps()) {
            kinds.merge(gap.kind(), 1, Integer::sum);
            if (PARTIAL.equals(gap.kind())) {
                failed += gap.failed();
                notAsked += gap.notAsked();
            }
        }
        StringBuilder line = new StringBuilder(coverage.source()).append(": ")
                .append(count(coverage.snapshots(), "snapshot", "snapshots"));
        if (coverage.gaps().isEmpty()) {
            return line.append("; no gaps").toString();
        }
        String separator = "; gaps: ";
        for (Map.Entry<String, Integer> kind : kinds.entrySet()) {
            if (kind.getValue() > 0) {
                line.append(separator).append(kind.getValue()).append(' ').append(kind.getKey());
                if (PARTIAL.equals(kind.getKey())) {
                    line.append(" (").append(failed).append(" failed, ").append(notAsked).append(" not asked)");
                }
                separator = ", ";
            }
        }
        return line.toString();
    }

    private static String count(long n, String one, String many) {
        return n + " " + (n == 1 ? one : many);
    }

    /**
     * Writes {@code words} from {@code first}, broken at spaces into lines of at most {@link #WIDTH} characters, each
     * further line starting with {@code continued}; a longer word stays whole.
     */
    private static void line(StringBuilder text, String first, String continued, String words) {
        StringBuilder line = new StringBuilder(first);
        boolean empty = true;
        for (String word : words.split(" ", -1)) {
            if (empty) {
                line.append(word);
                empty = false;
            } else if (line.length() + 1 + word.length() > WIDTH) {
                text.append(line).append('\n');
                line = new StringBuilder(continued).append(word);
            } else {
                line.append(' ').append(word);
            }
        }
        text.append(line).append('\n');
    }
}
