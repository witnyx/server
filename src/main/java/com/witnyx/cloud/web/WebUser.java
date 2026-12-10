package com.witnyx.cloud.web;

import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

/**
 * The person of a signed-in session (plan C5A, ruling 8): who they are and which tenant they belong to, and nothing
 * the provider said. Controllers take it with {@code @AuthenticationPrincipal WebUser user} and work inside the
 * tenant's scope.
 *
 * @param identity the person's id in {@code identities}
 * @param tenant   the person's tenant
 */
public record WebUser(UUID identity, UUID tenant) implements Serializable {

    public WebUser {
        Objects.requireNonNull(identity, "identity");
        Objects.requireNonNull(tenant, "tenant");
    }

    /** The person as evidence names them: {@code user:<uuid>}. */
    public String actor() {
        return "user:" + identity;
    }
}
