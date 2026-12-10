package com.witnyx.cloud.web;

import java.time.Instant;

/**
 * One sighting of today's ledger answer for a finding (plan C5A, ruling 14 and amendment A12), as the dossier
 * computes it ({@code KnownWhenCitations.forFinding}).
 *
 * @param source       the ledger source, such as {@code osv} or {@code cisa-kev}
 * @param kind         {@code listed} (the source's earliest listing) or {@code exploited} (the earliest listing that
 *                     marks it exploited)
 * @param at           the "known no later than" time; for a day-precision sighting, 00:00 UTC of its date
 * @param dayPrecision true when the source states a calendar date only: show {@code at} as that date
 * @param grade        {@code observed} or {@code reconstructed}
 */
public record KnownWhenView(String source, String kind, Instant at, boolean dayPrecision, String grade) {
}
