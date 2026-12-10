package com.witnyx.cloud.ledger.nvd;

import com.witnyx.cloud.feeds.FeedUrls;
import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ledger.BatchItemResult;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.BatchRun;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.osv.OsvTargets;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The NVD lookups (spec section 6.3, rulings 17, 20 and 22): NVD's publication date and change history of each CVE
 * that the latest OSV answers name, stored as one batch run of source {@code nvd} on the system chain.
 * <p>
 * A CVE is asked for until NVD has published it: the targets are the CVEs of {@link OsvTargets#cveIds()} that have
 * no {@code nvd} observation in the ledger yet, in ID order, at most {@code max-cves} per run. The daily run builds
 * after its snapshotters, so an answer that gave an observation takes its CVE off the next day's list, while a
 * failed fetch, or an answer without results (a CVE NVD does not have yet), is simply asked again the next day.
 * Each target has two items, fetched together and keyed with the run's start from the clock, in UTC with
 * milliseconds, so that every day's answers keep their {@code ledger_fetches} rows:
 * <ul>
 *   <li>{@code cve:<CVE>@<run start>}, {@code GET <base>/rest/json/cves/2.0?cveId=<CVE>}: the record, with
 *       {@code published};</li>
 *   <li>{@code history:<CVE>@<run start>}, {@code GET <base>/rest/json/cvehistory/2.0?cveId=<CVE>}: the change
 *       dates, for the dossier.</li>
 * </ul>
 * A configured API key goes in the {@code apiKey} header of every request and nowhere else: not in a URL, the
 * manifest, the entry or a log line. Requests are {@code interval-with-key} or {@code interval-without-key} apart,
 * and each is tried up to three times, ten seconds apart, after a network error, a timeout or a 5xx (NVD answers 503
 * now and then). The run is recorded in every case; log lines hold counts only.
 */
@Component
public class NvdSnapshotter implements LedgerSnapshotter {

    /** The snapshot source, and the ledger source of the observations derived from it. */
    public static final String SOURCE = "nvd";

    /** How a record item's key starts: {@code cve:<CVE>@<run start>}. */
    public static final String CVE_PREFIX = "cve:";

    /** How a history item's key starts: {@code history:<CVE>@<run start>}. */
    public static final String HISTORY_PREFIX = "history:";

    /** The manifest's context member: how many CVEs were not fully asked for because the run stopped after failures. */
    static final String NOT_ASKED_CONTEXT = "cves-not-asked";

    static final String JSON = "application/json";

    static final String API_KEY_HEADER = "apiKey";

    /** Tries per item: only {@code network}, {@code timeout} and HTTP 5xx are tried again. */
    static final int ATTEMPTS = 3;

    static final Duration RETRY_DELAY = Duration.ofSeconds(10);

    private static final Logger LOG = LoggerFactory.getLogger(NvdSnapshotter.class);

    private static final DateTimeFormatter RUN_START =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private final NvdProperties nvd;
    private final OsvTargets targets;
    private final LedgerStore ledger;
    private final BatchRecorder recorder;
    private final Clock clock;

    public NvdSnapshotter(NvdProperties nvd, OsvTargets targets, LedgerStore ledger, BatchRecorder recorder,
                          Clock clock) {
        this.nvd = Objects.requireNonNull(nvd, "nvd");
        this.targets = Objects.requireNonNull(targets, "targets");
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.recorder = Objects.requireNonNull(recorder, "recorder");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public String name() {
        return SOURCE;
    }

    @Override
    public int order() {
        return 30;
    }

    /**
     * Asks NVD about each CVE it has not given an observation for yet; nothing at all when disabled or when there is
     * none.
     *
     * @throws java.util.concurrent.CancellationException when the thread is interrupted; nothing is recorded
     */
    @Override
    public void snapshot() {
        if (!nvd.enabled()) {
            LOG.info("ledger: nvd disabled by configuration; nothing fetched");
            return;
        }
        List<String> cves = targets.cveIds().stream()
                .filter(cve -> Identifiers.CVE.matcher(cve).matches())
                .sorted()
                .toList();
        // An nvd observation's only alias is its CVE, so these are exactly the CVEs NVD has given an observation for.
        Set<String> published = ledger.aliasesOf(cves, SOURCE);
        List<String> pending = cves.stream().filter(cve -> !published.contains(cve)).toList();
        if (pending.isEmpty()) {
            LOG.info("ledger: nvd has no CVE to look up; nothing fetched");
            return;
        }
        List<String> chosen = pending.subList(0, Math.min(pending.size(), nvd.maxCves()));
        String runStart = RUN_START.format(clock.instant());
        Map<String, String> headers = nvd.hasApiKey() ? Map.of(API_KEY_HEADER, nvd.apiKey()) : Map.of();
        BatchRun run = recorder.start(SOURCE, nvd.base(),
                new BatchRecorder.BatchOptions(JSON, nvd.maxBytes(), ATTEMPTS, RETRY_DELAY, nvd.interval()));
        int failed = 0;
        int asked = 0;
        for (String cve : chosen) {
            if (run.failing()) {
                break;
            }
            Map<String, String> query = Map.of("cveId", cve);
            URI record = FeedUrls.resolve(nvd.base(), List.of("rest", "json", "cves", "2.0"), query);
            failed += failures(run.get(CVE_PREFIX + cve + "@" + runStart, record, headers, null));
            if (run.failing()) {
                break;
            }
            URI history = FeedUrls.resolve(nvd.base(), List.of("rest", "json", "cvehistory", "2.0"), query);
            failed += failures(run.get(HISTORY_PREFIX + cve + "@" + runStart, history, headers, null));
            asked++;
        }
        int notAsked = chosen.size() - asked;
        if (notAsked > 0) {
            run.context(NOT_ASKED_CONTEXT, String.valueOf(notAsked));
        }
        run.finish();
        LOG.info("ledger: nvd looked up {} CVEs in {} items ({} failed) {}", asked, 2 * asked, failed,
                nvd.hasApiKey() ? "with an API key" : "without an API key");
        if (notAsked > 0) {
            LOG.warn("ledger: nvd stopped after {} failed items in a row; CVEs not looked up in this run: {}",
                    BatchRun.MAX_FAILED_IN_A_ROW, notAsked);
        }
        if (pending.size() > chosen.size()) {
            LOG.warn("ledger: nvd reached max-cves ({}); CVEs left for the next run: {}",
                    nvd.maxCves(), pending.size() - chosen.size());
        }
    }

    private static int failures(BatchItemResult item) {
        return item.failure() == null ? 0 : 1;
    }
}
