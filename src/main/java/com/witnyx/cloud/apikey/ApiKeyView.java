package com.witnyx.cloud.apikey;

import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * One of a service's keys as the web app lists it (plan C5A, ruling 15): what tells it apart and whether it still
 * works. Never the key, which is not stored, and never its hash.
 *
 * @param prefix    {@code wxk_} and the next 8 characters of the key
 * @param createdAt when the key was made
 * @param revokedAt when the key was revoked, or null while it is active
 */
public record ApiKeyView(String prefix, Instant createdAt, @Nullable Instant revokedAt) {
}
