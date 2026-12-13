package com.witnyx.cloud.radar;

/**
 * What one {@link Remediation#processTenant} run did for one tenant: counts only, for the job's summary line.
 *
 * @param deploys       the production deploys processed; the cursor moved past each of them
 * @param fixed         the findings closed as {@code fixed}, one entry each
 * @param removed       the findings closed as {@code removed}, one entry each
 * @param notApplicable the findings closed as {@code not_applicable}, one entry each
 */
public record RemediationResult(int deploys, int fixed, int removed, int notApplicable) {
}
