package com.witnyx.cloud.radar;

/**
 * What one {@link Radar#matchTenant} run did for one tenant: counts only, for the job's summary line.
 *
 * @param deploys        the latest production deploys read, one per service and environment
 * @param components     the components asked about: their package URL parses, has a version and gives a package key
 * @param skipped        the components with a stored package URL that could not be asked about: it does not parse,
 *                       has no version or gives no package key
 * @param opened         the findings opened, one {@code finding_opened} entry each
 * @param notAffected    the {@code not_affected_recorded} entries
 * @param newlyExploited the findings already open that were marked exploited; a finding that opens exploited counts
 *                       in {@code opened} only
 */
public record RadarResult(int deploys, int components, int skipped, int opened, int notAffected,
                          int newlyExploited) {
}
