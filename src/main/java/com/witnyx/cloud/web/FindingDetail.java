package com.witnyx.cloud.web;

import java.util.List;

/**
 * {@code GET /api/v1/findings/{findingId}}: one finding, its timeline, known-when and response times (plan C5A,
 * interface 4 and rulings 13 and 14).
 *
 * @param finding   the finding
 * @param events    its evidence entries, oldest first
 * @param knownWhen today's ledger answer for it, one row per sighting; empty when the ledger has none
 * @param response  its response clock, as the dossier measures it
 */
public record FindingDetail(FindingSummary finding, List<FindingEvent> events, List<KnownWhenView> knownWhen,
                            ResponseView response) {
}
