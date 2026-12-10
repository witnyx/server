package com.witnyx.cloud.ingest;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code witnyx.ingest}: how much one API key may upload (spec section 8, rulings 9 and 10). Invalid values,
 * and missing ones, which bind as 0, stop the application at start-up.
 *
 * @param uploadsPerHour   uploads one key may make in any rolling hour, at least 1
 * @param maxSbomBytes     the cap on the {@code sbom} part, at least 1
 * @param maxReportBytes   the cap on the {@code report} part, at least 1
 * @param maxMetadataBytes the cap on the {@code metadata} part, at least 1
 */
@ConfigurationProperties("witnyx.ingest")
public record IngestProperties(int uploadsPerHour, long maxSbomBytes, long maxReportBytes, int maxMetadataBytes) {

    public IngestProperties {
        if (uploadsPerHour < 1) {
            throw new IllegalArgumentException("witnyx.ingest.uploads-per-hour must be at least 1");
        }
        if (maxSbomBytes < 1) {
            throw new IllegalArgumentException("witnyx.ingest.max-sbom-bytes must be at least 1");
        }
        if (maxReportBytes < 1) {
            throw new IllegalArgumentException("witnyx.ingest.max-report-bytes must be at least 1");
        }
        if (maxMetadataBytes < 1) {
            throw new IllegalArgumentException("witnyx.ingest.max-metadata-bytes must be at least 1");
        }
    }
}
