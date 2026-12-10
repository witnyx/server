package com.witnyx.cloud.tenant;

import java.time.Instant;

/**
 * A person of a tenant and whether they have signed in to the web app (plan C5A, ruling 22). No name and no email
 * address: the owner knows whom they invited.
 *
 * @param actor     the person, {@code user:<uuid>}
 * @param linked    true once a sign-in has linked a provider account to the person; false while only invited
 * @param createdAt when the owner added the person
 */
public record IdentityStatus(String actor, boolean linked, Instant createdAt) {
}
