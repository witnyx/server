package com.witnyx.cloud.dossier;

/**
 * One export (ruling 14): the name of the zip's one folder, the seq of the {@code export} entry on the tenant's chain,
 * the SHA-256 of {@code SHA256SUMS} that the entry carries, and the SHA-256 and size of the zip as written.
 */
public record ExportResult(String folder, long exportSeq, String checksumsSha256, String zipSha256, long bytes) {
}
