package com.witnyx.cloud.ingest;

import java.util.List;

/**
 * What the upload keeps from an SBOM the core read (spec section 5): the facts that go into the deploy entry and
 * the component rows. Text from the SBOM is already cut (see {@link SbomIntake}).
 *
 * @param sha256            the SHA-256 of the SBOM's bytes, 64 lowercase hex characters
 * @param format            {@code cyclonedx} or {@code spdx}
 * @param specVersion       the format's version as the SBOM states it when version-shaped (digits and dots, as 1.6 or 2.3), else null
 * @param components        the number of components
 * @param componentsWithPurl the number of components with a package URL that names a version
 * @param rows              one row per component, in SBOM order
 */
public record ParsedSbom(String sha256, String format, String specVersion, int components, int componentsWithPurl,
                         List<ComponentRow> rows) {

    public ParsedSbom {
        rows = List.copyOf(rows);
    }

    /**
     * One component.
     *
     * @param position its place in the SBOM, from 0
     * @param purl     the core's canonical package URL when the component has one with a version, otherwise null
     * @param name     at most 2,048 characters, or null
     * @param version  at most 2,048 characters, or null
     */
    public record ComponentRow(int position, String purl, String name, String version) {
    }
}
