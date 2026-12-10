package com.witnyx.cloud.anchor;

import java.io.Serial;
import java.util.Objects;

/**
 * Why a timestamp request produced no usable token. The message is fixed text written in code: it never holds
 * the provider's response, a header or a lower-level exception's message, and no cause is attached.
 */
public final class TimestampException extends Exception {

    @Serial
    private static final long serialVersionUID = 1L;

    public enum Kind {
        /** No complete response: connection refused or reset, or no response within the timeout. */
        NETWORK,
        /** An HTTP status outside 200 to 299. */
        HTTP_STATUS,
        /** A response body over 64 KiB. */
        TOO_LARGE,
        /** The provider answered with a status other than granted or grantedWithMods. */
        REJECTED,
        /** Not a timestamp response, or a token that does not answer this request, or no signer certificate. */
        BAD_RESPONSE,
        /** The signer certificate lacks the critical timeStamping usage, or the signature does not verify. */
        BAD_SIGNATURE,
        /** The signer certificate does not chain to a configured trust anchor. */
        UNTRUSTED,
        /** The token's genTime is more than 10 minutes from this server's clock. */
        CLOCK_SKEW
    }

    private final Kind kind;

    public TimestampException(Kind kind, String message) {
        super(message);
        this.kind = Objects.requireNonNull(kind, "kind");
    }

    public Kind kind() {
        return kind;
    }
}
