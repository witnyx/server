package com.witnyx.cloud.dossier;

import java.util.Objects;
import java.util.UUID;

/**
 * A component of a deploy, as evidence names it: by deploy and position, never by package URL.
 *
 * @param deploy   the deploy's id
 * @param position the component's position in the deploy's SBOM
 * @param purl     its package URL from {@code deploy_components} (customer text), or null when absent
 */
public record ComponentRef(UUID deploy, int position, String purl) {

    public ComponentRef {
        Objects.requireNonNull(deploy, "deploy");
    }
}
