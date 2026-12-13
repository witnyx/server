package com.witnyx.cloud.ledger.euvd;

import com.witnyx.cloud.feeds.FeedUrls;
import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ledger.BatchItemResult;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.BatchRun;
import com.witnyx.cloud.ledger.LedgerJson;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import com.witnyx.cloud.ledger.euvd.EuvdProperties.Order;
import com.witnyx.cloud.ledger.osv.OsvTargets;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.jdbc.core.SqlTypeValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.math.BigInteger;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The daily EUVD searches (spec section 6.3, rulings 17, 20 and 21): EUVD's record of each CVE that the latest OSV
 * answers name, stored as one batch run of source {@code euvd} on the system chain.
 * <p>
 * The targets are {@link OsvTargets#cveIds()}. A run searches those that are due, at most {@code max-cves}, in
 * {@code order} ({@link EuvdProperties}, issue #18): a target is due when no search of it was stored, or when
 * {@code search-again-after} days have passed since the UTC day of the run that last stored one, as its key says,
 * or when that day is later than this run's (the clock was set back). Each search is one item,
 * {@code GET <base>/api/search?text=<CVE>&size=100}, keyed {@code <CVE>@<run start>}: the run's start from the
 * clock, in UTC with milliseconds. EUVD is searched every day, and {@code ledger_fetches} keeps only the first row of
 * a key, so the run's start keeps each day's answer apart. EUVD's text search also finds records that only mention
 * the CVE, so while fewer records than the answer's {@code total} have been read, the next page ({@code page=1},
 * {@code page=2}, ... as EUVD counts from 0) is asked for as an item keyed {@code <CVE>:p<n>@<run start>}, at most 10
 * pages per CVE and not after a page that adds no new record ID. A CVE still short then is counted in the run's
 * context as {@code incomplete-cves}. After {@value BatchRun#MAX_FAILED_IN_A_ROW} failed items in a row the run
 * stops asking and records the CVEs not asked as {@code cves-not-asked}. A search is tried up to three times, ten
 * seconds apart, after a network error, a timeout or a 5xx, and searches are {@code interval} apart. The run is
 * recorded in every case; log lines hold counts only.
 */
@Component
public class EuvdSnapshotter implements LedgerSnapshotter {

    /** The snapshot source, and the ledger source of the observations derived from it. */
    public static final String SOURCE = "euvd";

    static final String JSON = "application/json";

    /** Results per search: far more than the records that name one CVE. */
    static final String PAGE_SIZE = "100";

    /** Tries per item: only {@code network}, {@code timeout} and HTTP 5xx are tried again. */
    static final int ATTEMPTS = 3;

    static final Duration RETRY_DELAY = Duration.ofSeconds(10);

    /** At most this many pages are read for one CVE. */
    static final int MAX_PAGES = 10;

    /** The manifest's context member: how many CVEs had fewer records read than EUVD counted. */
    static final String INCOMPLETE_CONTEXT = "incomplete-cves";

    /** The manifest's context member: how many CVEs were not searched because the run stopped after failures. */
    static final String NOT_ASKED_CONTEXT = "cves-not-asked";

    private static final Logger LOG = LoggerFactory.getLogger(EuvdSnapshotter.class);

    private static final DateTimeFormatter RUN_START =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    /** By year, then by number, both as numbers, the newest first: {@code CVE-2025-10000} before CVE-2025-9999. */
    static final Comparator<String> NEWEST_FIRST = Comparator.<String, Integer>comparing(cve -> year(cve))
            .thenComparing(cve -> new BigInteger(cve.substring(cve.indexOf('-', 4) + 1)))
            .reversed();

    /**
     * The last stored search of each CVE: the largest run start of its first page's keys, {@code <CVE>@<run start>}.
     * Pages' keys ({@code <CVE>:p<n>@...}) do not match a CVE ID. The run starts have one width, so their largest in
     * byte order is the latest.
     */
    private static final String LAST_SEARCHED = """
            SELECT split_part(item_key, '@', 1) AS cve, max(split_part(item_key, '@', 2) COLLATE "C") AS run_start
            FROM ledger_fetches
            WHERE source = ? AND split_part(item_key, '@', 1) = ANY (?)
            GROUP BY split_part(item_key, '@', 1)""";

    private final EuvdProperties euvd;
    private final OsvTargets targets;
    private final BatchRecorder recorder;
    private final JdbcClient jdbc;
    private final Clock clock;

    public EuvdSnapshotter(EuvdProperties euvd, OsvTargets targets, BatchRecorder recorder, JdbcClient jdbc,
                           Clock clock) {
        this.euvd = Objects.requireNonNull(euvd, "euvd");
        this.targets = Objects.requireNonNull(targets, "targets");
        this.recorder = Objects.requireNonNull(recorder, "recorder");
        this.jdbc = Objects.requireNonNull(jdbc, "jdbc");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public String name() {
        return SOURCE;
    }

    @Override
    public int order() {
        return 20;
    }

    /**
     * Runs one day's searches; nothing at all when disabled or when the latest OSV answers name no CVE.
     *
     * @throws java.util.concurrent.CancellationException when the thread is interrupted; nothing is recorded
     */
    @Override
    public void snapshot() {
        if (!euvd.enabled()) {
            LOG.info("ledger: euvd disabled by configuration; nothing fetched");
            return;
        }
        List<String> cves = targets.cveIds().stream()
                .filter(cve -> Identifiers.CVE.matcher(cve).matches())
                .toList();
        if (cves.isEmpty()) {
            LOG.info("ledger: euvd has no CVE to search for; nothing fetched");
            return;
        }
        Instant start = clock.instant();
        LocalDate today = LocalDate.ofInstant(start, ZoneOffset.UTC);
        long days = euvd.searchAgainAfter().toDays();
        Map<String, LocalDate> last = lastSearched(cves, today);
        Comparator<String> order = euvd.order() == Order.NEWEST_FIRST ? NEWEST_FIRST
                : Comparator.<String, LocalDate>comparing(last::get, Comparator.nullsFirst(Comparator.naturalOrder()))
                        .thenComparing(NEWEST_FIRST);
        List<String> due = cves.stream()
                .filter(cve -> !last.containsKey(cve) || !last.get(cve).plusDays(days).isAfter(today))
                .sorted(order)
                .toList();
        if (due.size() < cves.size()) {
            LOG.info("ledger: euvd left out {} CVEs that are not due again yet (search-again-after: {})",
                    cves.size() - due.size(), days == 1 ? "1 day" : days + " days");
        }
        if (due.isEmpty()) {
            LOG.info("ledger: euvd has no CVE due for a search; nothing fetched");
            return;
        }
        List<String> chosen = due.subList(0, Math.min(due.size(), euvd.maxCves()));
        String runStart = RUN_START.format(start);
        BatchRun run = recorder.start(SOURCE, euvd.base(),
                new BatchRecorder.BatchOptions(JSON, euvd.maxBytes(), ATTEMPTS, RETRY_DELAY, euvd.interval()));
        int failed = 0;
        int incomplete = 0;
        int searched = 0;
        for (String cve : chosen) {
            if (run.failing()) {
                break;
            }
            searched++;
            Search search = search(run, cve, runStart);
            failed += search.failed();
            if (search.incomplete()) {
                incomplete++;
            }
        }
        int notSearched = chosen.size() - searched;
        if (incomplete > 0) {
            run.context(INCOMPLETE_CONTEXT, String.valueOf(incomplete));
        }
        if (notSearched > 0) {
            run.context(NOT_ASKED_CONTEXT, String.valueOf(notSearched));
        }
        run.finish();
        LOG.info("ledger: euvd searched for {} CVEs ({} failed)", searched, failed);
        if (incomplete > 0) {
            LOG.warn("ledger: euvd could not read every record for some CVEs; CVEs with an incomplete search: {}",
                    incomplete);
        }
        if (notSearched > 0) {
            LOG.warn("ledger: euvd stopped after {} failed items in a row; CVEs not searched in this run: {}",
                    BatchRun.MAX_FAILED_IN_A_ROW, notSearched);
        }
        if (due.size() > chosen.size()) {
            LOG.warn("ledger: euvd reached max-cves ({}); CVEs not searched in this run: {}",
                    euvd.maxCves(), due.size() - chosen.size());
        }
    }

    /**
     * The UTC day of the run that last stored a search of each of the CVEs, for those with one on or before
     * {@code today}. A day after it (the clock was set back) says nothing of when the CVE is due, so it is left out,
     * as is a key whose run start does not read as one.
     */
    private Map<String, LocalDate> lastSearched(List<String> cves, LocalDate today) {
        Object[] ids = cves.toArray();
        Map<String, LocalDate> last = new HashMap<>();
        jdbc.sql(LAST_SEARCHED)
                .param(SOURCE)
                .param((SqlTypeValue) (ps, index, sqlType, typeName) ->
                        ps.setArray(index, ps.getConnection().createArrayOf("text", ids)))
                .query((RowCallbackHandler) rs -> {
                    LocalDate day = day(rs.getString("run_start"));
                    if (day != null && !day.isAfter(today)) {
                        last.put(rs.getString("cve"), day);
                    }
                });
        return last;
    }

    /** The UTC day of a run start as {@link #RUN_START} writes it, or null when it does not read as one. */
    private static LocalDate day(String runStart) {
        if (runStart == null) {
            return null;
        }
        try {
            return LocalDate.ofInstant(Instant.from(RUN_START.parse(runStart)), ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static int year(String cve) {
        return Integer.parseInt(cve.substring(4, cve.indexOf('-', 4)));
    }

    /** The outcome of one CVE's search: its failed items, and whether fewer records were read than EUVD counts. */
    private record Search(int failed, boolean incomplete) {
    }

    /**
     * Searches one CVE: the first page, then further pages while fewer than {@code total} records have been read,
     * at most {@value #MAX_PAGES} pages. Paging stops at a failed page, at a page that adds no record ID not seen
     * before, and when the run is failing.
     */
    private Search search(BatchRun run, String cve, String runStart) {
        int failed = 0;
        Set<String> seen = new HashSet<>();
        long total = -1;
        for (int page = 0; page < MAX_PAGES; page++) {
            Map<String, String> query = new LinkedHashMap<>();
            query.put("text", cve);
            query.put("size", PAGE_SIZE);
            if (page > 0) {
                query.put("page", String.valueOf(page));
            }
            URI url = FeedUrls.resolve(euvd.base(), List.of("api", "search"), query);
            String key = (page == 0 ? cve : cve + ":p" + page) + "@" + runStart;
            BatchItemResult item = run.get(key, url, Map.of(), null);
            if (item.failure() != null) {
                failed++;
                break;
            }
            int before = seen.size();
            long answered = read(item.body(), seen);
            if (page == 0) {
                total = answered;
            }
            if (total < 0 || seen.size() >= total || seen.size() == before || run.failing()) {
                break;
            }
        }
        return new Search(failed, total >= 0 && seen.size() < total);
    }

    /** Adds the record IDs of a search answer to {@code seen}; returns its {@code total}, or -1 when unreadable. */
    private static long read(byte[] body, Set<String> seen) {
        try {
            JsonNode answer = LedgerJson.read(body);
            JsonNode items = answer.isObject() ? answer.get("items") : null;
            JsonNode total = answer.isObject() ? answer.get("total") : null;
            if (items == null || !items.isArray() || total == null || !total.isIntegralNumber()) {
                return -1;
            }
            for (JsonNode record : items.values()) {
                JsonNode id = record.isObject() ? record.get("id") : null;
                if (id != null && id.isString()) {
                    seen.add(id.stringValue());
                }
            }
            return total.asLong();
        } catch (LedgerRejectedException e) {
            return -1;
        }
    }
}
