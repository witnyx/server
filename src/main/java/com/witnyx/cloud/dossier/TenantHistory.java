package com.witnyx.cloud.dossier;

import java.util.List;
import java.util.Objects;

/**
 * One tenant's history as its evidence chain records it (ruling 2), read by {@link TenantHistoryReader}, never from
 * the {@code deploys}, {@code findings} or {@code alert_deliveries} tables. Every finding carries its whole history
 * and its response clock (ruling 11); its {@code knownWhen} is null, since today's ledger answer is added later.
 *
 * @param tenant     the tenant
 * @param chain      the head of the tenant chain that the history was read up to
 * @param deploys    every {@code deploy} entry, in seq order
 * @param uploadGaps every {@code upload_gap_reported} entry, in seq order
 * @param findings   every finding the chain opened, in the order of their {@code finding_opened} entries
 */
public record TenantHistory(
        TenantRef tenant,
        ChainRef chain,
        List<DeployRecord> deploys,
        List<UploadGapRecord> uploadGaps,
        List<FindingRecord> findings) {

    public TenantHistory {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(chain, "chain");
        deploys = List.copyOf(Objects.requireNonNull(deploys, "deploys"));
        uploadGaps = List.copyOf(Objects.requireNonNull(uploadGaps, "uploadGaps"));
        findings = List.copyOf(Objects.requireNonNull(findings, "findings"));
    }
}
