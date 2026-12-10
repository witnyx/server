package com.witnyx.cloud.anchor;

import java.time.Instant;
import java.util.Objects;

/**
 * A checked RFC 3161 timestamp.
 *
 * @param provider      the provider name from configuration
 * @param qualified     the provider's {@code qualified} flag from configuration
 * @param tokenDer      the DER-encoded {@code TimeStampToken} (a CMS {@code ContentInfo}), the form
 *                      {@code openssl ts -verify -token_in} reads
 * @param genTime       the token's {@code genTime}
 * @param serialNumber  the token's serial number in decimal
 * @param signerSubject the signer certificate's subject in RFC 2253 form. It comes from the provider, so it is
 *                      outside text: cut it to 200 characters before it goes into an evidence subject.
 */
public record TimestampResult(
        String provider, boolean qualified, byte[] tokenDer, Instant genTime, String serialNumber,
        String signerSubject) {

    public TimestampResult {
        Objects.requireNonNull(provider, "provider");
        Objects.requireNonNull(tokenDer, "tokenDer");
        Objects.requireNonNull(genTime, "genTime");
        Objects.requireNonNull(serialNumber, "serialNumber");
        Objects.requireNonNull(signerSubject, "signerSubject");
    }
}
