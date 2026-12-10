package com.witnyx.cloud.feeds;

import java.net.URI;
import java.util.Objects;

/**
 * One fetched body, exactly as the server sent it: never decoded, never re-encoded.
 *
 * @param uri         the URI that was requested (redirects are never followed, so it is also the one that answered)
 * @param status      the HTTP status, always 200 to 299
 * @param contentType the raw {@code Content-Type} header value, or {@code null} when the server sent none
 * @param body        the exact bytes received
 */
public record FetchResult(URI uri, int status, String contentType, byte[] body) {

    public FetchResult {
        Objects.requireNonNull(uri, "uri");
        Objects.requireNonNull(body, "body");
    }
}
