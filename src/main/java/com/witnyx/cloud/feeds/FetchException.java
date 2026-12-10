package com.witnyx.cloud.feeds;

import java.io.Serial;
import java.util.Objects;

/**
 * Why a fetch produced no body. The message is fixed text written in code: it never holds the response body,
 * a header or the text of a lower-level exception, and no cause is attached, because those can carry text
 * from the server. Evidence records the {@link #failure()}, never the message.
 */
public final class FetchException extends Exception {

    @Serial
    private static final long serialVersionUID = 1L;

    public enum Kind { REFUSED_URL, HTTP_STATUS, TOO_LARGE, TIMEOUT, NETWORK }

    private final Kind kind;
    private final Integer status;

    /** Any kind except {@link Kind#HTTP_STATUS}, which {@link #httpStatus(int)} makes. */
    public FetchException(Kind kind, String message) {
        super(message);
        this.kind = Objects.requireNonNull(kind, "kind");
        if (kind == Kind.HTTP_STATUS) {
            throw new IllegalArgumentException("use FetchException.httpStatus(int) for an HTTP status");
        }
        this.status = null;
    }

    private FetchException(int status) {
        super("HTTP status " + status);
        this.kind = Kind.HTTP_STATUS;
        this.status = status;
    }

    /** A response whose status is outside 200 to 299. */
    public static FetchException httpStatus(int status) {
        return new FetchException(status);
    }

    public Kind kind() {
        return kind;
    }

    /** The HTTP status for {@link Kind#HTTP_STATUS}, otherwise {@code null}. */
    public Integer status() {
        return status;
    }

    /** The failure word for this kind: the {@link Failure} of the same name. */
    public Failure failure() {
        return switch (kind) {
            case REFUSED_URL -> Failure.REFUSED_URL;
            case HTTP_STATUS -> Failure.HTTP_STATUS;
            case TOO_LARGE -> Failure.TOO_LARGE;
            case TIMEOUT -> Failure.TIMEOUT;
            case NETWORK -> Failure.NETWORK;
        };
    }

    /** The failure as evidence records it, for example {@code http_status}. */
    public String wireName() {
        return failure().wireName();
    }
}
