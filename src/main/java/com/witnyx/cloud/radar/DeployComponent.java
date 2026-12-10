package com.witnyx.cloud.radar;

/**
 * One component of a deploy's SBOM that has a versioned package URL.
 *
 * @param position its place in the SBOM, from 0; evidence names a component by deploy and position
 * @param purl     the stored canonical package URL
 */
public record DeployComponent(int position, String purl) {
}
