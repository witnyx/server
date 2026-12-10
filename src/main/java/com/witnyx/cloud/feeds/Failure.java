package com.witnyx.cloud.feeds;

/**
 * Why a fetch or a store produced no usable body, as one fixed word (ruling 13). The words appear as
 * {@code failure} in {@code source_unavailable} entries (plan C1) and in the items of ledger manifests (plan C2),
 * and the dossier (plan C4) reads them back, so wire names never change. Constants may be added at the end.
 * <p>
 * The first five are the {@link FetchException.Kind}s of the same name. Why the ledger does not use a body it did
 * store is a separate vocabulary, {@code ledger.Rejection}, because there the body exists.
 */
public enum Failure {

    /** The URL was refused before the network was touched: no host, or a scheme that is not allowed. */
    REFUSED_URL("refused_url"),

    /** The response status was outside 200 to 299; a redirect is one, since redirects are never followed. */
    HTTP_STATUS("http_status"),

    /** The body was larger than the cap. */
    TOO_LARGE("too_large"),

    /** No complete response arrived within the request timeout. */
    TIMEOUT("timeout"),

    /** The connection failed or the response was malformed, or the fetch failed in some other way. */
    NETWORK("network"),

    /** A body was fetched but could not be validated or stored; it is not in the artefact store. */
    NOT_STORED("not_stored");

    private final String wireName;

    Failure(String wireName) {
        this.wireName = wireName;
    }

    /** The word written into evidence, for example {@code http_status}. */
    public String wireName() {
        return wireName;
    }

    /**
     * The constant with this wire name.
     *
     * @throws IllegalArgumentException for any other text, {@code null} included; the message never quotes it
     */
    public static Failure fromWireName(String wireName) {
        for (Failure failure : values()) {
            if (failure.wireName.equals(wireName)) {
                return failure;
            }
        }
        throw new IllegalArgumentException("unknown failure wire name");
    }
}
