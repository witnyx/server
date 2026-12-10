package com.witnyx.cloud.radar;

import java.util.UUID;

/**
 * One component of a deploy, as evidence names it: the deploy and the component's place in its SBOM.
 *
 * @param deploy   the deploy's id
 * @param position the component's position, from 0
 */
public record ComponentKey(UUID deploy, int position) {
}
