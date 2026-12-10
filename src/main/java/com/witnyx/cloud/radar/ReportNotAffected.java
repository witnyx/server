package com.witnyx.cloud.radar;

import com.witnyx.cloud.ingest.PurlBounds;
import com.witnyx.cloud.ingest.StrictJson;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Reads the approved "not affected" decisions of a stored CLI report, report v1 (plan C3, ruling 7). The CLI gives a
 * finding the status {@code not_affected} only for a {@code .witnyx.yml} entry that a person approved
 * ({@code details.assessment.approvedBy}), and the status becomes {@code active} when the entry has expired, so the
 * status is the decision, and the approver must be there. Only the kinds {@code exploited} and {@code vulnerability} count: they are the
 * kinds that carry a vulnerability identifier. A finding with the status {@code pending_review} is a proposal and
 * never counts.
 * <p>
 * The report is customer text. Nothing from it goes into an exception or a log line here, and a report that does
 * not parse gives an empty list: it was checked when it was uploaded, so the caller counts this as a gap.
 */
public final class ReportNotAffected {

    private ReportNotAffected() {
    }

    /**
     * The decisions in report order. A finding without a non-blank text {@code details.assessment.approvedBy}, or
     * without a text {@code id} or {@code component.purl}, or whose {@code id} or {@code purl} is blank, or whose {@code purl} is over the {@link PurlBounds}, is skipped. Aliases that are not non-blank text are left out.
     */
    public static List<NotAffected> read(byte[] report) {
        JsonNode root;
        try {
            root = StrictJson.read(report);
        } catch (IllegalArgumentException e) {
            return List.of();
        }
        JsonNode findings = root.path("findings");
        if (!findings.isArray()) {
            return List.of();
        }
        List<NotAffected> decisions = new ArrayList<>();
        for (int index = 0; index < findings.size(); index++) {
            JsonNode finding = findings.get(index);
            if (!"not_affected".equals(text(finding.path("status")))) {
                continue;
            }
            String kind = text(finding.path("kind"));
            if (!"exploited".equals(kind) && !"vulnerability".equals(kind)) {
                continue;
            }
            // The decision needs a person's approval (spec 6.1). Only its presence is checked: the name is never read
            // into a value, a log line or evidence.
            if (text(finding.path("details").path("assessment").path("approvedBy")) == null) {
                continue;
            }
            String id = text(finding.path("id"));
            String purl = text(finding.path("component").path("purl"));
            // A report stored before the upload bounded its package URLs may hold one the core parses in quadratic time.
            if (id == null || purl == null || !PurlBounds.within(purl)) {
                continue;
            }
            Set<String> ids = new TreeSet<>();
            ids.add(id);
            for (JsonNode alias : finding.path("details").path("aliases")) {
                String text = text(alias);
                if (text != null) {
                    ids.add(text);
                }
            }
            decisions.add(new NotAffected(index, List.copyOf(ids), purl));
        }
        return List.copyOf(decisions);
    }

    /** The node's value when it is non-blank text, otherwise null. */
    private static String text(JsonNode node) {
        return node.isString() && !node.stringValue().isBlank() ? node.stringValue() : null;
    }
}
