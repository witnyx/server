package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.feeds.FeedUrls;
import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ingest.ProductionComponents;
import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.cloud.ledger.BatchItemResult;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.BatchRun;
import com.witnyx.cloud.ledger.LedgerJson;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The daily OSV snapshot (spec section 6.3, rulings 17 and 18): what OSV's own server says about each exact version
 * in production, stored as one batch run of source {@code osv} on the system chain.
 * <ol>
 *   <li>The distinct versioned package URLs of every service's current production deploy (ruling 19), without
 *       their {@code distro} qualifier ({@link #withoutDistro}), are asked of
 *       {@code POST <base>/v1/querybatch}, {@code batch-size} per request, as
 *       {@code {"queries":[{"package":{"purl":...}}, ...]}}. A result with a {@code next_page_token} is asked again,
 *       with {@code page_token}, in the next round, up to {@code max-pages} rounds in all. The request bodies are
 *       stored beside the answers.</li>
 *   <li>Each vulnerability an answer lists, an {@code (id, modified)} pair, is fetched in full with
 *       {@code GET <base>/v1/vulns/<id>} unless an earlier run stored it, at most {@code max-records} per run. The ID
 *       must match {@link Identifiers#OSV_ID} and {@code modified} {@link Identifiers#TIMESTAMP}; anything else is
 *       skipped and counted. After {@value BatchRun#MAX_FAILED_IN_A_ROW} failed items in a row the run stops asking
 *       for records, and the records under {@code max-records} it did not ask for are counted in the run's context as
 *       {@code records-not-asked}.</li>
 * </ol>
 * Item keys. A query item is {@code query@<run start>/<number>}: the run's start from the clock, in UTC with
 * milliseconds, and the item's number in the run, at least four digits ({@code query@2026-11-16T02:40:00.000Z/0001}).
 * A record item is {@code <id>@<modified>}, with {@code modified} as the item's {@code at}. {@code ledger_fetches}
 * keeps only the first row of a key, so a query key names its run: two runs never share one unless they start in
 * the same millisecond. A record key repeats on purpose, which is how a record already held is skipped. A record key
 * never holds a {@code /}, so the two kinds cannot be confused.
 * <p>
 * A query answer that is not usable JSON with one result per query ends the query phase: its bytes stay in the
 * manifest, and the records already listed are still fetched. A query or record answered with an error status is a
 * failed item. The run is finished and recorded in every case. Log lines hold counts only.
 */
@Component
public class OsvSnapshotter implements LedgerSnapshotter {

    /** The snapshot source, and the ledger source of the observations derived from it. */
    public static final String SOURCE = "osv";

    /** How every query item's key starts. */
    public static final String QUERY_PREFIX = "query@";

    static final String JSON = "application/json";

    /** Tries per item: only {@code network}, {@code timeout} and HTTP 5xx are tried again. */
    static final int ATTEMPTS = 3;

    static final Duration RETRY_DELAY = Duration.ofSeconds(10);

    /** The manifest's context member: how many records were not asked for because the run stopped after failures. */
    static final String NOT_ASKED_CONTEXT = "records-not-asked";

    private static final Logger LOG = LoggerFactory.getLogger(OsvSnapshotter.class);

    /** A page token is sent back in a request body only: printable ASCII, at most 1,024 characters. */
    private static final Pattern PAGE_TOKEN = Pattern.compile("[!-~]{1,1024}");

    private static final DateTimeFormatter RUN_START =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private final OsvProperties osv;
    private final LedgerProperties ledger;
    private final ProductionComponents production;
    private final BatchRecorder recorder;
    private final Clock clock;

    public OsvSnapshotter(OsvProperties osv, LedgerProperties ledger, ProductionComponents production,
                          BatchRecorder recorder, Clock clock) {
        this.osv = Objects.requireNonNull(osv, "osv");
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.production = Objects.requireNonNull(production, "production");
        this.recorder = Objects.requireNonNull(recorder, "recorder");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** True for a query item's key: {@code query@...} with a {@code /}, which no record key holds. */
    public static boolean isQueryKey(String itemKey) {
        return itemKey != null && itemKey.startsWith(QUERY_PREFIX) && itemKey.indexOf('/') > 0;
    }

    @Override
    public String name() {
        return SOURCE;
    }

    @Override
    public int order() {
        return 10;
    }

    /**
     * Runs one snapshot; nothing at all when disabled or when no package URL is in production.
     *
     * @throws java.util.concurrent.CancellationException when the thread is interrupted; nothing is recorded
     */
    @Override
    public void snapshot() {
        if (!osv.enabled()) {
            LOG.info("ledger: osv disabled by configuration; nothing fetched");
            return;
        }
        List<String> purls = withoutDistro(production.purls(ledger.productionEnvironments()));
        if (purls.isEmpty()) {
            LOG.info("ledger: osv has no package URL in production; nothing fetched");
            return;
        }
        String runStart = RUN_START.format(clock.instant());
        BatchRun run = recorder.start(SOURCE, osv.base(),
                new BatchRecorder.BatchOptions(JSON, osv.maxBytes(), ATTEMPTS, RETRY_DELAY, Duration.ZERO));
        Counts counts = new Counts();
        Map<String, Vulnerability> listed = query(run, runStart, purls, counts);
        fetchRecords(run, listed.values(), counts);
        if (counts.notAsked > 0) {
            run.context(NOT_ASKED_CONTEXT, String.valueOf(counts.notAsked));
        }
        run.finish();
        LOG.info("ledger: osv asked about {} package URLs in {} query items ({} failed) and found {} vulnerabilities "
                        + "({} entries skipped as malformed); {} records fetched ({} failed), {} already held",
                purls.size(), counts.queryItems, counts.failedQueryItems, listed.size(), counts.skipped,
                counts.records, counts.failedRecords, counts.held);
        if (counts.unpaged > 0) {
            LOG.warn("ledger: osv stopped asking for further pages after {} rounds; next pages left: {}",
                    osv.maxPages(), counts.unpaged);
        }
        if (counts.notAsked > 0) {
            LOG.warn("ledger: osv stopped after {} failed items in a row; records not fetched in this run: {}",
                    BatchRun.MAX_FAILED_IN_A_ROW, counts.notAsked);
        }
        if (counts.overCap > 0) {
            LOG.warn("ledger: osv reached max-records ({}); records left for the next run: {}",
                    osv.maxRecords(), counts.overCap);
        }
    }

    /**
     * The package URLs to ask OSV about: the stored ones without their {@code distro} qualifier, each once, in
     * order. OSV answers a package URL with a {@code distro} with no records at all; the records it lists without
     * one carry an entry per distribution release, and known-when reads only the package's own (issue #16). The
     * epoch stays: OSV reads it in the version. Intake writes {@code distro} first when it keeps it, and a canonical
     * package URL has no other {@code ?}.
     */
    static List<String> withoutDistro(List<String> purls) {
        TreeSet<String> asked = new TreeSet<>();
        for (String purl : purls) {
            int distro = purl.indexOf("?distro=");
            int next = distro < 0 ? -1 : purl.indexOf('&', distro);
            asked.add(distro < 0 ? purl
                    : next < 0 ? purl.substring(0, distro)
                    : purl.substring(0, distro) + "?" + purl.substring(next + 1));
        }
        return List.copyOf(asked);
    }

    /** The batch queries, round by round; returns every vulnerability listed, once, in answer order. */
    private Map<String, Vulnerability> query(BatchRun run, String runStart, List<String> purls, Counts counts) {
        URI url = FeedUrls.resolve(osv.base(), List.of("v1", "querybatch"), Map.of());
        Map<String, Vulnerability> listed = new LinkedHashMap<>();
        List<Query> pending = new ArrayList<>(purls.size());
        for (String purl : purls) {
            pending.add(new Query(purl, null));
        }
        int rounds = 0;
        while (!pending.isEmpty() && rounds < osv.maxPages()) {
            rounds++;
            List<Query> next = new ArrayList<>();
            for (int from = 0; from < pending.size(); from += osv.batchSize()) {
                List<Query> batch = pending.subList(from, Math.min(pending.size(), from + osv.batchSize()));
                counts.queryItems++;
                BatchItemResult item = run.post(queryKey(runStart, counts.queryItems), url, JSON, body(batch),
                        Map.of());
                if (item.failure() != null) {
                    counts.failedQueryItems++;
                    continue;
                }
                Optional<List<Result>> answer = readAnswer(item.body());
                if (answer.isEmpty() || answer.get().size() != batch.size()) {
                    LOG.warn("ledger: osv query item {} is not a usable answer; no further query is sent",
                            counts.queryItems);
                    return listed;
                }
                for (int i = 0; i < batch.size(); i++) {
                    Result result = answer.get().get(i);
                    counts.skipped += result.skipped();
                    for (Vulnerability vulnerability : result.vulnerabilities()) {
                        listed.putIfAbsent(vulnerability.key(), vulnerability);
                    }
                    if (result.nextPageToken() != null) {
                        next.add(new Query(batch.get(i).purl(), result.nextPageToken()));
                    }
                }
            }
            pending = next;
        }
        counts.unpaged = pending.size();
        return listed;
    }

    /**
     * The records not held yet, up to {@code max-records}. Once the run is failing, the records under the cap are
     * counted as not asked instead of fetched.
     */
    private void fetchRecords(BatchRun run, Collection<Vulnerability> vulnerabilities, Counts counts) {
        for (Vulnerability vulnerability : vulnerabilities) {
            if (recorder.fetched(SOURCE, vulnerability.key())) {
                counts.held++;
                continue;
            }
            if (counts.records + counts.notAsked == osv.maxRecords()) {
                counts.overCap++;
                continue;
            }
            if (run.failing()) {
                counts.notAsked++;
                continue;
            }
            counts.records++;
            URI url = FeedUrls.resolve(osv.base(), List.of("v1", "vulns", vulnerability.id()), Map.of());
            BatchItemResult item = run.get(vulnerability.key(), url, Map.of(), vulnerability.modified());
            if (item.failure() != null) {
                counts.failedRecords++;
            }
        }
    }

    private static String queryKey(String runStart, int number) {
        return QUERY_PREFIX + runStart + "/" + String.format(Locale.ROOT, "%04d", number);
    }

    /** {@code {"queries":[{"package":{"purl":...},"page_token":...}, ...]}} as canonical JSON. */
    private static byte[] body(List<Query> batch) {
        List<Object> queries = new ArrayList<>(batch.size());
        for (Query query : batch) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("package", Map.of("purl", query.purl()));
            if (query.pageToken() != null) {
                entry.put("page_token", query.pageToken());
            }
            queries.add(entry);
        }
        return CanonicalJson.canonicalBytes(Map.of("queries", queries));
    }

    /**
     * Reads a query answer: an object whose {@code results} array holds one object per query, each with an optional
     * {@code vulns} array of {@code {"id", "modified"}} and an optional {@code next_page_token}. A vulnerability whose
     * ID or {@code modified} does not match its pattern, and a page token that is not 1 to 1,024 printable ASCII
     * characters, are skipped and counted; an empty token means no next page.
     *
     * @return the results in query order, or empty when the answer is not usable: not JSON as {@link LedgerJson}
     *         reads it, or not of that shape
     */
    static Optional<List<Result>> readAnswer(byte[] body) {
        JsonNode root;
        try {
            root = LedgerJson.read(body);
        } catch (LedgerRejectedException e) {
            return Optional.empty();
        }
        JsonNode results = root.isObject() ? root.get("results") : null;
        if (results == null || !results.isArray()) {
            return Optional.empty();
        }
        List<Result> answer = new ArrayList<>(results.size());
        for (JsonNode result : results.values()) {
            if (!result.isObject()) {
                return Optional.empty();
            }
            JsonNode vulns = result.get("vulns");
            if (vulns != null && !vulns.isNull() && !vulns.isArray()) {
                return Optional.empty();
            }
            List<Vulnerability> vulnerabilities = new ArrayList<>();
            int skipped = 0;
            if (vulns != null && vulns.isArray()) {
                for (JsonNode vuln : vulns.values()) {
                    String id = string(vuln, "id");
                    String modified = string(vuln, "modified");
                    if (id != null && Identifiers.OSV_ID.matcher(id).matches()
                            && modified != null && Identifiers.TIMESTAMP.matcher(modified).matches()) {
                        vulnerabilities.add(new Vulnerability(id, modified));
                    } else {
                        skipped++;
                    }
                }
            }
            String token = null;
            JsonNode next = result.get("next_page_token");
            if (next != null && !next.isNull() && !(next.isString() && next.stringValue().isEmpty())) {
                if (next.isString() && PAGE_TOKEN.matcher(next.stringValue()).matches()) {
                    token = next.stringValue();
                } else {
                    skipped++;
                }
            }
            answer.add(new Result(List.copyOf(vulnerabilities), skipped, token));
        }
        return Optional.of(List.copyOf(answer));
    }

    private static String string(JsonNode node, String name) {
        JsonNode value = node.isObject() ? node.get(name) : null;
        return value != null && value.isString() ? value.stringValue() : null;
    }

    /** One query of a batch: a package URL and, from the second round on, the page to ask for. */
    private record Query(String purl, String pageToken) {
    }

    /** One result of a query answer, in query order. */
    record Result(List<Vulnerability> vulnerabilities, int skipped, String nextPageToken) {
    }

    /** One vulnerability a result lists: its OSV ID and {@code modified}, both pattern-checked. */
    record Vulnerability(String id, String modified) {

        /** The record item's key, {@code <id>@<modified>}. */
        String key() {
            return id + "@" + modified;
        }
    }

    /** What one run did, for its log lines. */
    private static final class Counts {
        int queryItems;
        int failedQueryItems;
        int skipped;
        int unpaged;
        int records;
        int failedRecords;
        int held;
        int overCap;
        int notAsked;
    }
}
