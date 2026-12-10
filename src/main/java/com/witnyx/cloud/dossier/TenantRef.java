package com.witnyx.cloud.dossier;

import java.util.Objects;
import java.util.UUID;

/**
 * The tenant a dossier is about.
 *
 * @param id    the tenant's id
 * @param name  the tenant's current name (customer text)
 * @param chain the id of the tenant's evidence chain
 */
public record TenantRef(UUID id, String name, long chain) {

    public TenantRef {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(name, "name");
    }
}
