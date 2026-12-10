package com.witnyx.cloud.alert;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;

/**
 * Signs and checks acknowledge tokens (ruling 12). A token is {@code base64url(payload) "." base64url(MAC)}, without
 * padding. The payload is 73 bytes: the version byte {@code 1}, the tenant, finding, identity and message UUIDs (16
 * bytes each, big-endian), then the expiry in epoch seconds (8 bytes, big-endian). The MAC is HMAC-SHA256 of the
 * payload. A token is a capability, so no message here ever holds one.
 */
@Component
public class AckTokens {

    /** What {@link #verify} found. */
    public enum Status { VALID, EXPIRED, INVALID }

    /**
     * The answer of {@link #verify}.
     *
     * @param status what was found
     * @param token  what the token says; null unless the signature is good ({@code VALID} or {@code EXPIRED})
     */
    public record Verification(Status status, AckToken token) {
    }

    static final int VERSION = 1;
    static final int PAYLOAD_BYTES = 1 + 4 * 16 + 8;
    static final int MAC_BYTES = 32;

    private static final Logger LOG = LoggerFactory.getLogger(AckTokens.class);
    private static final String HMAC = "HmacSHA256";
    private static final Verification INVALID = new Verification(Status.INVALID, null);
    /** The longest text {@link #verify} looks at; a real token is 142 characters. */
    private static final int MAX_TOKEN_CHARS = 200;

    private final AlertProperties properties;
    private final Clock clock;

    public AckTokens(AlertProperties properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
    }

    /**
     * The token for {@code token}; its expiry is cut to whole seconds.
     *
     * @throws IllegalStateException when alerts are disabled or have no key
     */
    public String sign(AckToken token) {
        Objects.requireNonNull(token, "token");
        byte[] payload = payload(token);
        byte[] mac = mac(properties.ackKeyBytes(), payload);
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString(payload) + "." + encoder.encodeToString(mac);
    }

    /**
     * The acknowledge link for {@code token}: the base URL, one slash, {@code ack}, one slash and the token.
     *
     * @throws IllegalStateException when alerts are disabled or have no key
     */
    public String link(AckToken token) {
        String signed = sign(token);
        URI base = properties.ackBaseUrl();
        String text = base.toString();
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == '/') {
            end--;
        }
        return text.substring(0, end) + "/ack/" + signed;
    }

    /**
     * Checks a token taken from a request. The MAC is checked first, then the expiry: a link whose time has come is
     * {@code EXPIRED} (the token is returned so that the page can say which finding), anything else that is not a
     * token this key signed is {@code INVALID}. Never throws.
     */
    public Verification verify(String text) {
        try {
            return check(text);
        } catch (RuntimeException unexpected) {
            LOG.warn("alerts: could not check an acknowledge link ({})", unexpected.getClass().getName());
            return INVALID;
        }
    }

    private Verification check(String text) {
        if (!properties.enabled() || text == null || text.length() > MAX_TOKEN_CHARS) {
            return INVALID;
        }
        byte[] key;
        try {
            key = properties.ackKeyBytes();
        } catch (IllegalStateException noKey) {
            return INVALID;
        }
        int dot = text.indexOf('.');
        if (dot < 0 || dot != text.lastIndexOf('.')) {
            return INVALID;
        }
        byte[] payload = decodeCanonical(text.substring(0, dot), PAYLOAD_BYTES);
        byte[] mac = decodeCanonical(text.substring(dot + 1), MAC_BYTES);
        if (payload == null || mac == null || payload[0] != VERSION) {
            return INVALID;
        }
        if (!MessageDigest.isEqual(mac(key, payload), mac)) {
            return INVALID;
        }
        ByteBuffer buffer = ByteBuffer.wrap(payload, 1, payload.length - 1);
        AckToken token = new AckToken(uuid(buffer), uuid(buffer), uuid(buffer), uuid(buffer),
                Instant.ofEpochSecond(buffer.getLong()));
        Instant now = clock.instant();
        return new Verification(now.isBefore(token.expires()) ? Status.VALID : Status.EXPIRED, token);
    }

    /**
     * Decodes unpadded base64url of exactly {@code length} bytes, or returns null. The text must be the one
     * encoding of its bytes, so a changed spare bit in the last character is refused too.
     */
    private static byte[] decodeCanonical(String text, int length) {
        if (text.length() != (length * 4 + 2) / 3) {
            return null;
        }
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(text);
        } catch (IllegalArgumentException notBase64) {
            return null;
        }
        if (bytes.length != length
                || !Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(text)) {
            return null;
        }
        return bytes;
    }

    private static byte[] payload(AckToken token) {
        ByteBuffer buffer = ByteBuffer.allocate(PAYLOAD_BYTES);
        buffer.put((byte) VERSION);
        put(buffer, Objects.requireNonNull(token.tenant(), "tenant"));
        put(buffer, Objects.requireNonNull(token.finding(), "finding"));
        put(buffer, Objects.requireNonNull(token.identity(), "identity"));
        put(buffer, Objects.requireNonNull(token.message(), "message"));
        buffer.putLong(Objects.requireNonNull(token.expires(), "expires").getEpochSecond());
        return buffer.array();
    }

    private static void put(ByteBuffer buffer, UUID id) {
        buffer.putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits());
    }

    private static UUID uuid(ByteBuffer buffer) {
        return new UUID(buffer.getLong(), buffer.getLong());
    }

    private static byte[] mac(byte[] key, byte[] payload) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return mac.doFinal(payload);
        } catch (GeneralSecurityException impossible) {
            throw new IllegalStateException("HMAC-SHA256 is not available", impossible);
        }
    }
}
