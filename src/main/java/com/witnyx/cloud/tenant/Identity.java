package com.witnyx.cloud.tenant;

import java.time.Instant;
import java.util.UUID;

/**
 * The person behind a pseudonymous actor (spec section 6.4). {@code actor} is {@code user:<uuid>}, as evidence
 * entries name it. The name and email address are personal data, so {@link #toString()} shows only the actor.
 */
public record Identity(String actor, UUID tenantId, String displayName, String email, Instant createdAt) {

    @Override
    public String toString() {
        return "Identity[actor=" + actor + ", tenantId=" + tenantId + "]";
    }
}
