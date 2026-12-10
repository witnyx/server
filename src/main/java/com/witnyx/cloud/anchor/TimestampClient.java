package com.witnyx.cloud.anchor;

/** One RFC 3161 timestamp provider (spec section 6.2). */
public interface TimestampClient {

    /** The provider name from configuration, recorded with each anchor. */
    String name();

    /** Whether the provider is a qualified eIDAS timestamp provider, recorded with each anchor. */
    boolean qualified();

    /**
     * Timestamps a SHA-256 digest and returns the checked token.
     *
     * @throws IllegalArgumentException unless {@code sha256Digest} is 32 bytes
     * @throws TimestampException       when no token that passes every check arrived
     */
    TimestampResult timestamp(byte[] sha256Digest) throws TimestampException;
}
