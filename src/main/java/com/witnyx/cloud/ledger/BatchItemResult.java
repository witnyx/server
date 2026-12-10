package com.witnyx.cloud.ledger;

import com.witnyx.cloud.feeds.Failure;

import java.net.URI;
import java.util.Objects;

/**
 * The outcome of one item of a {@link BatchRun}, as its manifest records it, plus the stored bytes.
 *
 * @param key           the item's key, unique within the run
 * @param method        {@code GET} or {@code POST}
 * @param url           the URL asked
 * @param at            the caller's "as of" for the item (for example a record's {@code modified}), or null
 * @param requestSha256 the stored request body of a POST, otherwise null (also when it could not be stored)
 * @param sha256        the stored response body, or null when the item failed
 * @param bytes         the stored body's length, or null when the item failed
 * @param httpStatus    the last HTTP status received, or null when no status line arrived
 * @param failure       why no body was stored, or null when one was
 * @param body          the stored bytes, or null when the item failed; not copied, so not to be changed
 */
public record BatchItemResult(String key, String method, URI url, String at, String requestSha256, String sha256,
                              Integer bytes, Integer httpStatus, Failure failure, byte[] body) {

    public BatchItemResult {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(url, "url");
    }

    /** The item as the manifest records it: everything but the body. */
    Manifest.Item item() {
        return new Manifest.Item(key, method, url.toString(), at, requestSha256, sha256, bytes, httpStatus,
                failure == null ? null : failure.wireName());
    }
}
