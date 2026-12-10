package com.witnyx.cloud.ingest;

import tools.jackson.databind.JsonNode;

import java.util.Objects;

/**
 * The structural check on the optional {@code report} part (ruling 12). The report is the CI's own record of what
 * {@code witnyx check} saw, so it is stored as received once it passes. There is no full JSON Schema
 * validation, which would need a new dependency.
 */
public final class ReportCheck {

    /**
     * The {@code schema} value of a report v1. The same string as {@code Report.SCHEMA} and
     * {@code UploadRules.REPORT_SCHEMA} in {@code witnyx/witnyx} (plan K2, Interface 2): change the three
     * together. It is a name, not a link.
     */
    public static final String SCHEMA_V1 = "https://witnyx.dev/schemas/report/v1.json";

    private ReportCheck() {
    }

    /**
     * Checks, in this order, that the report is strict JSON (UTF-8, one value, no duplicate member), that it is a
     * report v1 ({@code schema} is {@link #SCHEMA_V1}, {@code tool.name} is {@code witnyx} and
     * {@code sbom.sha256} is a string), and that {@code sbom.sha256} equals the uploaded SBOM's SHA-256, and then that no finding's {@code component.purl}
     * is over the {@link PurlBounds} (scan F9).
     *
     * @throws IngestException {@link IngestError#TOO_LARGE} with the report's own message for a report over
     *                         {@link StrictJson#MAX_TOKENS} (plan C5B1, ruling W15); {@link IngestError#REPORT_NOT_JSON},
     *                         {@link IngestError#REPORT_NOT_V1} (also, with a message naming the bound, for a package URL over
     *                         {@link PurlBounds}) or {@link IngestError#REPORT_SBOM_MISMATCH}
     */
    public static void check(byte[] report, String sbomSha256) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(sbomSha256, "sbomSha256");
        JsonNode root;
        try {
            root = StrictJson.read(report);
        } catch (IllegalArgumentException e) {
            if (StrictJson.TOO_MANY_VALUES.equals(e.getMessage())) {
                throw IngestErrors.tooManyValues(DeployController.REPORT);
            }
            throw new IngestException(IngestError.REPORT_NOT_JSON);
        }
        JsonNode sha256 = root.path("sbom").path("sha256");
        if (!SCHEMA_V1.equals(stringAt(root.path("schema")))
                || !"witnyx".equals(stringAt(root.path("tool").path("name")))
                || !sha256.isString()) {
            throw new IngestException(IngestError.REPORT_NOT_V1);
        }
        if (!sbomSha256.equals(sha256.stringValue())) {
            throw new IngestException(IngestError.REPORT_SBOM_MISMATCH);
        }
        for (JsonNode finding : root.path("findings")) {
            JsonNode purl = finding.path("component").path("purl");
            if (!purl.isString()) {
                continue;
            }
            if (PurlBounds.tooLong(purl.stringValue())) {
                throw new IngestException(IngestError.REPORT_NOT_V1, null,
                        "a package URL in the report's findings is longer than " + PurlBounds.MAX_LENGTH
                                + " characters");
            }
            if (PurlBounds.tooManySlashes(purl.stringValue())) {
                throw new IngestException(IngestError.REPORT_NOT_V1, null,
                        "a package URL in the report's findings has more than " + PurlBounds.MAX_SLASHES
                                + " slashes after pkg:");
            }
        }
    }

    private static String stringAt(JsonNode node) {
        return node.isString() ? node.stringValue() : null;
    }
}
