package com.witnyx.cloud.dossier;

import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.core.report.TerminalText;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

/**
 * Writes {@code dossier.json}, format version 1: the {@link Dossier} record tree as one line of RFC 8785 canonical
 * JSON and a final newline.
 *
 * <ul>
 *   <li>Each record is an object whose keys are its component names; a list is an array in the model's order; a
 *       null component is a JSON {@code null}, never left out.</li>
 *   <li>UUIDs are lowercase; instants are {@code uuuu-MM-dd'T'HH:mm:ss.SSS'Z'}; a day-precision sighting's
 *       {@code asOf} is the date {@code uuuu-MM-dd}; durations are ISO 8601; the scope's kind is its wire name.</li>
 *   <li>Every customer string (the tenant's and services' names, environments, events, commits, package URLs,
 *       upload-gap reasons and people's names) and a sighting's {@code historyRef}, which is feed text, pass
 *       {@link TerminalText#safe} first (spec section 8). Ids, record ids, hashes, sources, grades, the provider's
 *       configured name and the fixed words of the model match fixed patterns and are written as they are.</li>
 *   <li>The root object also has {@code dossier} ({@link Dossier#FORMAT}), {@code statement} and
 *       {@code limitations}.</li>
 * </ul>
 */
public final class DossierJson {

    private static final DateTimeFormatter INSTANT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("uuuu-MM-dd").withZone(ZoneOffset.UTC);

    private DossierJson() {
    }

    /** The bytes of {@code dossier.json}: the canonical UTF-8 text, then one {@code '\n'}. */
    public static byte[] write(Dossier dossier) {
        byte[] json = CanonicalJson.canonicalBytes(dossier(dossier));
        byte[] line = Arrays.copyOf(json, json.length + 1);
        line[json.length] = '\n';
        return line;
    }

    private static Map<String, Object> dossier(Dossier d) {
        return object(
                "dossier", Dossier.FORMAT,
                "statement", Dossier.STATEMENT,
                "limitations", Dossier.LIMITATIONS,
                "generatedAt", instant(d.generatedAt()),
                "tenant", object(
                        "id", uuid(d.tenant().id()),
                        "name", text(d.tenant().name()),
                        "chain", d.tenant().chain()),
                "scope", scope(d.scope()),
                "serviceName", text(d.serviceName()),
                "chain", object(
                        "chain", d.chain().chain(),
                        "headSeq", d.chain().headSeq(),
                        "headHash", d.chain().headHash()),
                "deploys", each(d.deploys(), DossierJson::deploy),
                "currentAtStart", each(d.currentAtStart(), DossierJson::uuid),
                "quietPeriods", each(d.quietPeriods(), q -> object(
                        "environment", text(q.environment()),
                        "from", instant(q.from()),
                        "to", instant(q.to()))),
                "uploadGaps", each(d.uploadGaps(), DossierJson::uploadGap),
                "findings", each(d.findings(), DossierJson::finding),
                "coverage", each(d.coverage(), DossierJson::coverage),
                "anchoring", each(d.anchoring(), a -> object(
                        "chain", a.chain(),
                        "seq", a.seq(),
                        "anchor", a.anchor(),
                        "qualifiedAnchor", a.qualifiedAnchor())),
                "anchors", each(d.anchors(), DossierJson::anchor),
                "systemSeqs", d.systemSeqs());
    }

    private static Map<String, Object> scope(DossierScope s) {
        return object(
                "kind", s.kind().wireName(),
                "service", uuid(s.service()),
                "vulnerability", s.vulnerability(),
                "from", instant(s.from()),
                "to", instant(s.to()));
    }

    private static Map<String, Object> entry(EntryRef e) {
        return object(
                "chain", e.chain(),
                "seq", e.seq(),
                "hash", e.hash(),
                "recordedAt", instant(e.recordedAt()));
    }

    private static Map<String, Object> deploy(DeployRecord d) {
        return object(
                "entry", entry(d.entry()),
                "deploy", uuid(d.deploy()),
                "service", uuid(d.service()),
                "serviceName", text(d.serviceName()),
                "environment", text(d.environment()),
                "event", text(d.event()),
                "commit", text(d.commit()),
                "reportedAt", instant(d.reportedAt()),
                "metadata", d.metadata(),
                "sbom", d.sbom(),
                "report", d.report(),
                "components", d.components(),
                "componentsWithPurl", d.componentsWithPurl());
    }

    private static Map<String, Object> uploadGap(UploadGapRecord g) {
        return object(
                "entry", entry(g.entry()),
                "service", uuid(g.service()),
                "environment", text(g.environment()),
                "event", text(g.event()),
                "commit", text(g.commit()),
                "failedAt", instant(g.failedAt()),
                "reason", text(g.reason()));
    }

    private static Map<String, Object> finding(FindingRecord f) {
        return object(
                "finding", uuid(f.finding()),
                "service", uuid(f.service()),
                "serviceName", text(f.serviceName()),
                "environment", text(f.environment()),
                "ids", f.ids(),
                "idsCut", f.idsCut(),
                "component", object(
                        "deploy", uuid(f.component().deploy()),
                        "position", f.component().position(),
                        "purl", text(f.component().purl())),
                "opened", entry(f.opened()),
                "exploitedAtOpen", f.exploitedAtOpen(),
                "basis", each(f.basis(), b -> object(
                        "source", b.source(),
                        "record", b.record(),
                        "systemSeq", b.systemSeq())),
                "notAffected", each(f.notAffected(), n -> object(
                        "entry", entry(n.entry()),
                        "deploy", uuid(n.deploy()),
                        "report", n.report(),
                        "reportFinding", n.reportFinding())),
                "alerts", each(f.alerts(), a -> object(
                        "entry", entry(a.entry()),
                        "message", uuid(a.message()),
                        "recipient", a.recipient(),
                        "recipientName", text(a.recipientName()),
                        "reason", a.reason(),
                        "delivery", a.delivery())),
                "acknowledged", nullable(f.acknowledged(), a -> object(
                        "entry", entry(a.entry()),
                        "message", uuid(a.message()),
                        "actor", a.actor(),
                        "name", text(a.name()))),
                "closed", nullable(f.closed(), c -> object(
                        "entry", entry(c.entry()),
                        "as", c.as(),
                        "deploy", uuid(c.deploy()),
                        "at", instant(c.at()))),
                "clock", clock(f.clock()),
                "knownWhen", nullable(f.knownWhen(), k -> object(
                        "ids", k.ids(),
                        "listed", each(k.listed(), DossierJson::sighting),
                        "exploited", nullable(k.exploited(), DossierJson::sighting))));
    }

    private static Map<String, Object> clock(ClockRecord c) {
        return object(
                "opened", instant(c.opened()),
                "firstAcceptedAlert", instant(c.firstAcceptedAlert()),
                "acknowledged", instant(c.acknowledged()),
                "closed", instant(c.closed()),
                "timeToAcknowledge", duration(c.timeToAcknowledge()),
                "timeToFix", duration(c.timeToFix()),
                "fixMeasuredFrom", c.fixMeasuredFrom());
    }

    /** A day-precision sighting's {@code asOf} is a calendar date, never an instant (Global Constraints). */
    private static Map<String, Object> sighting(SightingRecord s) {
        return object(
                "source", s.source(),
                "record", s.record(),
                "grade", s.grade(),
                "asOf", s.dayPrecision() ? DAY.format(s.asOf()) : instant(s.asOf()),
                "dayPrecision", s.dayPrecision(),
                "historyRef", text(s.historyRef()),
                "document", s.document(),
                "systemSeq", s.systemSeq(),
                "via", s.via(),
                "viaSha256", s.viaSha256());
    }

    private static Map<String, Object> coverage(SourceCoverage c) {
        return object(
                "source", c.source(),
                "firstSnapshot", instant(c.firstSnapshot()),
                "firstSnapshotSeq", c.firstSnapshotSeq(),
                "snapshots", c.snapshots(),
                "gaps", each(c.gaps(), g -> object(
                        "kind", g.kind(),
                        "from", instant(g.from()),
                        "to", instant(g.to()),
                        "seq", g.seq(),
                        "failed", g.failed(),
                        "notAsked", g.notAsked())));
    }

    private static Map<String, Object> anchor(AnchorRecord a) {
        return object(
                "id", a.id(),
                "root", a.root(),
                "treeSize", a.treeSize(),
                "provider", a.provider(),
                "qualified", a.qualified(),
                "genTime", instant(a.genTime()),
                "token", a.token(),
                "trust", a.trust(),
                "leaves", each(a.leaves(), l -> object(
                        "chain", l.chain(),
                        "seq", l.seq(),
                        "entryHash", l.entryHash(),
                        "index", l.index(),
                        "proof", l.proof())));
    }

    /** Outside text (customer text, or a feed's history reference), made safe to show; null stays null. */
    private static String text(String outside) {
        return TerminalText.safe(outside);
    }

    private static String uuid(UUID id) {
        return id == null ? null : id.toString();
    }

    private static String instant(Instant instant) {
        return instant == null ? null : INSTANT.format(instant);
    }

    private static String duration(Duration duration) {
        return duration == null ? null : duration.toString();
    }

    private static <T> Object nullable(T value, Function<T, Object> write) {
        return value == null ? null : write.apply(value);
    }

    private static <T> List<Object> each(List<T> values, Function<T, Object> write) {
        return values.stream().map(write).toList();
    }

    /** An object from alternating keys and values; values may be null. */
    private static Map<String, Object> object(Object... keysAndValues) {
        Map<String, Object> object = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            object.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return object;
    }
}
