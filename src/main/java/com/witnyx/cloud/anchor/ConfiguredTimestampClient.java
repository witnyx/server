package com.witnyx.cloud.anchor;

import java.util.Objects;

/**
 * A timestamp client as configured, with the exact bytes of its provider's {@code trust-pem} file as they were
 * read when the client was built: the certificates that checked its tokens. Each anchor stores these bytes, so
 * the anchor stays verifiable after the operator changes or replaces the file (spec section 6.2).
 *
 * @param client   the client
 * @param trustPem the {@code trust-pem} bytes, or {@code null} when the provider has none. Copied in and out.
 */
public record ConfiguredTimestampClient(TimestampClient client, byte[] trustPem) {

    public ConfiguredTimestampClient {
        Objects.requireNonNull(client, "client");
        trustPem = trustPem == null ? null : trustPem.clone();
    }

    @Override
    public byte[] trustPem() {
        return trustPem == null ? null : trustPem.clone();
    }
}
