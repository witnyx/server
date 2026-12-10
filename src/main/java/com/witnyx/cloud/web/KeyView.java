package com.witnyx.cloud.web;

import com.witnyx.cloud.apikey.ApiKeyView;
import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * One upload key of a service, as the keys page lists it (plan C5A, interface 4 and ruling 15). The prefix is all
 * that is shown of a key; the key itself is shown once, when it is made ({@link NewKeyView}).
 *
 * @param prefix    {@code wxk_} and the next 8 characters of the key
 * @param createdAt when the key was made
 * @param revokedAt when it was revoked, or null while it is active
 */
public record KeyView(String prefix, Instant createdAt, @Nullable Instant revokedAt) {

    static KeyView of(ApiKeyView key) {
        return new KeyView(key.prefix(), key.createdAt(), key.revokedAt());
    }
}
