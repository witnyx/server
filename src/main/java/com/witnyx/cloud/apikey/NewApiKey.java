package com.witnyx.cloud.apikey;

import java.time.Instant;
import java.util.UUID;

/**
 * A key just made by {@link ApiKeys#create}: the only time the key itself exists outside the customer's CI. It is
 * shown once and never stored, so {@link #toString()} leaves it out, and a log line can never carry it by accident.
 *
 * @param id        the key's row ID
 * @param prefix    {@code wxk_} and the next 8 characters of the key, stored and shown to tell keys apart
 * @param key       the whole key, 47 characters
 * @param createdAt when the key was made, to the millisecond, as the table stores it
 */
public record NewApiKey(UUID id, String prefix, String key, Instant createdAt) {

    @Override
    public String toString() {
        return "NewApiKey[id=" + id + ", prefix=" + prefix + ", createdAt=" + createdAt + "]";
    }
}
