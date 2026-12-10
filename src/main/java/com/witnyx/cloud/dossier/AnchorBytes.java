package com.witnyx.cloud.dossier;

/**
 * The stored bytes of one anchor: its DER-encoded token and its provider's certificate chain.
 *
 * @param token the token, as stored
 * @param trust the certificate chain, as stored, or null when the anchor has none
 */
public record AnchorBytes(byte[] token, byte[] trust) {
}
