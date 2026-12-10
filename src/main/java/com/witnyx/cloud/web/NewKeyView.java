package com.witnyx.cloud.web;

import java.time.Instant;

/**
 * {@code POST /api/v1/services/{serviceId}/keys}: the key just made, the one answer that ever holds it (plan C5A,
 * interface 4 and ruling 15). Like {@code NewApiKey}, its {@link #toString()} leaves the key out, so a log line can
 * never carry it by accident.
 *
 * @param prefix    {@code wxk_} and the next 8 characters of the key, as the keys page lists it
 * @param key       the whole key, 47 characters, for the customer's CI
 * @param createdAt when the key was made
 */
public record NewKeyView(String prefix, String key, Instant createdAt) {

    @Override
    public String toString() {
        return "NewKeyView[prefix=" + prefix + ", createdAt=" + createdAt + "]";
    }
}
