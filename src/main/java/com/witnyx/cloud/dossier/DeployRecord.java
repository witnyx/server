package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * One {@code deploy} entry of the tenant chain: a deploy or a release of one service, as uploaded.
 *
 * @param entry             the {@code deploy} entry; its {@code recordedAt} is the authoritative time
 * @param deploy            the deploy's id
 * @param service           the service's id
 * @param serviceName       the service's name as uploaded (customer text)
 * @param environment       the environment (customer text)
 * @param event             {@code deploy} or {@code release}, as uploaded (customer text)
 * @param commit            the commit (customer text), or null
 * @param reportedAt        the time the customer's CI reported, labelled "reported by customer", or null
 * @param metadata          the SHA-256 of the stored metadata artefact
 * @param sbom              the SHA-256 of the stored SBOM artefact
 * @param report            the SHA-256 of the stored report artefact, or null
 * @param components        the SBOM's component count
 * @param componentsWithPurl how many of them have a package URL
 */
public record DeployRecord(
        EntryRef entry,
        UUID deploy,
        UUID service,
        String serviceName,
        String environment,
        String event,
        String commit,
        Instant reportedAt,
        String metadata,
        String sbom,
        String report,
        long components,
        long componentsWithPurl) {

    public DeployRecord {
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(deploy, "deploy");
        Objects.requireNonNull(service, "service");
        Objects.requireNonNull(serviceName, "serviceName");
        Objects.requireNonNull(environment, "environment");
        Objects.requireNonNull(event, "event");
        reportedAt = Dossier.millis(reportedAt);
        Objects.requireNonNull(metadata, "metadata");
        Objects.requireNonNull(sbom, "sbom");
    }
}
