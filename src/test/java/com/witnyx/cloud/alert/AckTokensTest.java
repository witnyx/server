package com.witnyx.cloud.alert;

import com.witnyx.cloud.alert.AckTokens.Status;
import com.witnyx.cloud.alert.AckTokens.Verification;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Signed acknowledge tokens (ruling 12): the layout, the MAC, the expiry and every way a token can be wrong. */
@ExtendWith(OutputCaptureExtension.class)
class AckTokensTest {

    private static final byte[] KEY_BYTES = sequence(32, 1);
    private static final String KEY = Base64.getEncoder().encodeToString(KEY_BYTES);
    private static final Instant NOW = Instant.parse("2026-11-16T12:00:00Z");
    private static final Duration VALID_FOR = Duration.ofDays(30);
    private static final UUID TENANT = UUID.fromString("00112233-4455-6677-8899-aabbccddeeff");
    private static final UUID FINDING = UUID.fromString("10111213-1415-1617-1819-1a1b1c1d1e1f");
    private static final UUID IDENTITY = UUID.fromString("20212223-2425-2627-2829-2a2b2c2d2e2f");
    private static final UUID MESSAGE = UUID.fromString("30313233-3435-3637-3839-3a3b3c3d3e3f");
    private static final Instant EXPIRES = NOW.plus(VALID_FOR);
    private static final AckToken TOKEN = new AckToken(TENANT, FINDING, IDENTITY, MESSAGE, EXPIRES);
    /**
     * A token whose text holds both '-' and '_': the tenant is 0xFF bytes, and the identity starts at payload offset
     * 33, a multiple of three, with the bytes FB EF BE repeated, which encode to '-' five times.
     */
    private static final AckToken URL_SAFE_TOKEN = new AckToken(new UUID(-1L, -1L), FINDING,
            new UUID(0xFBEFBEFBEFBEFBEFL, 0xBEFBEFBEFBEFBEFBL), MESSAGE, EXPIRES);

    private final MutableClock clock = new MutableClock(NOW);
    private final AckTokens tokens = new AckTokens(properties(true, "https://app.example.com", KEY), clock);

    @Test
    void aSignedTokenVerifiesAndGivesBackWhatWasSigned() {
        Verification verification = tokens.verify(tokens.sign(TOKEN));

        assertThat(verification.status()).isEqualTo(Status.VALID);
        assertThat(verification.token()).isEqualTo(TOKEN);
    }

    @Test
    void theExpiryIsKeptToTheSecond() {
        AckToken withMillis = new AckToken(TENANT, FINDING, IDENTITY, MESSAGE, EXPIRES.plusMillis(999));

        assertThat(tokens.verify(tokens.sign(withMillis)).token()).isEqualTo(TOKEN);
    }

    @Test
    void signingTheSameTokenTwiceGivesTheSameText() {
        assertThat(tokens.sign(TOKEN)).isEqualTo(tokens.sign(TOKEN));
    }

    /** Decodes a token by hand and checks every byte field and the MAC against an HMAC computed in the test. */
    @Test
    void theTokenHasTheLayoutOfRuling12() throws GeneralSecurityException {
        String text = tokens.sign(TOKEN);

        String[] parts = text.split("\\.", -1);
        assertThat(parts).hasSize(2);
        assertThat(text).doesNotContain("=").matches("[A-Za-z0-9_.-]+");
        assertThat(parts[0]).hasSize(98);
        assertThat(parts[1]).hasSize(43);
        byte[] payload = Base64.getUrlDecoder().decode(parts[0]);
        byte[] mac = Base64.getUrlDecoder().decode(parts[1]);

        assertThat(payload).hasSize(73);
        assertThat(payload[0]).isEqualTo((byte) 1);
        assertThat(Arrays.copyOfRange(payload, 1, 17)).isEqualTo(uuidBytes(TENANT));
        assertThat(Arrays.copyOfRange(payload, 17, 33)).isEqualTo(uuidBytes(FINDING));
        assertThat(Arrays.copyOfRange(payload, 33, 49)).isEqualTo(uuidBytes(IDENTITY));
        assertThat(Arrays.copyOfRange(payload, 49, 65)).isEqualTo(uuidBytes(MESSAGE));
        assertThat(Arrays.copyOfRange(payload, 65, 73))
                .isEqualTo(ByteBuffer.allocate(8).putLong(EXPIRES.getEpochSecond()).array());
        assertThat(mac).hasSize(32).isEqualTo(hmac(KEY_BYTES, payload));
    }

    @Test
    void theFirstUuidBytesAreBigEndian() {
        byte[] payload = Base64.getUrlDecoder().decode(tokens.sign(TOKEN).split("\\.")[0]);

        assertThat(payload[1]).isEqualTo((byte) 0x00);
        assertThat(payload[2]).isEqualTo((byte) 0x11);
        assertThat(payload[16]).isEqualTo((byte) 0xff);
        assertThat(payload[65]).isEqualTo((byte) 0);
        assertThat(payload[72]).isEqualTo((byte) (EXPIRES.getEpochSecond() & 0xff));
    }

    /**
     * A token is valid while the clock is before its expiry and expired from the expiry on: one millisecond before
     * is valid, the instant itself is not. A link therefore never works at or after the time it was promised to end.
     */
    @Test
    void aTokenIsValidUntilItsExpiryAndExpiredAtAndAfter() {
        String text = tokens.sign(TOKEN);

        clock.set(EXPIRES.minusMillis(1));
        assertThat(tokens.verify(text).status()).isEqualTo(Status.VALID);
        clock.set(EXPIRES);
        assertThat(tokens.verify(text).status()).isEqualTo(Status.EXPIRED);
        clock.set(EXPIRES.plusMillis(1));
        assertThat(tokens.verify(text).status()).isEqualTo(Status.EXPIRED);
        clock.set(EXPIRES.plus(Duration.ofDays(365)));
        assertThat(tokens.verify(text).status()).isEqualTo(Status.EXPIRED);
    }

    @Test
    void anExpiredTokenStillSaysWhatItWasSignedFor() {
        clock.set(EXPIRES.plusSeconds(1));

        Verification verification = tokens.verify(tokens.sign(TOKEN));

        assertThat(verification.status()).isEqualTo(Status.EXPIRED);
        assertThat(verification.token()).isEqualTo(TOKEN);
    }

    @Test
    void aTokenFromBeforeTheEpochIsExpired() {
        AckToken old = new AckToken(TENANT, FINDING, IDENTITY, MESSAGE, Instant.ofEpochSecond(-5));

        assertThat(tokens.verify(tokens.sign(old)).status()).isEqualTo(Status.EXPIRED);
    }

    @Test
    void aFlippedBitAnywhereInThePayloadOrTheMacIsInvalid() {
        String[] parts = tokens.sign(TOKEN).split("\\.");
        byte[] payload = Base64.getUrlDecoder().decode(parts[0]);
        byte[] mac = Base64.getUrlDecoder().decode(parts[1]);

        for (int bit = 0; bit < payload.length * 8; bit++) {
            byte[] changed = payload.clone();
            changed[bit / 8] ^= (byte) (1 << (bit % 8));
            assertThat(tokens.verify(join(changed, mac)))
                    .as("payload bit %d", bit).isEqualTo(new Verification(Status.INVALID, null));
        }
        for (int bit = 0; bit < mac.length * 8; bit++) {
            byte[] changed = mac.clone();
            changed[bit / 8] ^= (byte) (1 << (bit % 8));
            assertThat(tokens.verify(join(payload, changed)))
                    .as("MAC bit %d", bit).isEqualTo(new Verification(Status.INVALID, null));
        }
    }

    /** The last character of each half holds spare bits; changing them must not give a second valid text. */
    @Test
    void aChangedSpareBitInTheEncodingIsInvalid() {
        String text = tokens.sign(TOKEN);
        int dot = text.indexOf('.');
        char lastOfPayload = text.charAt(dot - 1);
        char lastOfMac = text.charAt(text.length() - 1);

        String payloadChanged = text.substring(0, dot - 1) + neighbour(lastOfPayload) + text.substring(dot);
        String macChanged = text.substring(0, text.length() - 1) + neighbour(lastOfMac);

        assertThat(tokens.verify(payloadChanged).status()).isEqualTo(Status.INVALID);
        assertThat(tokens.verify(macChanged).status()).isEqualTo(Status.INVALID);
    }

    @Test
    void aTokenSignedWithAnotherKeyIsInvalid() {
        AckTokens other = new AckTokens(properties(true, "https://app.example.com",
                Base64.getEncoder().encodeToString(sequence(32, 77))), clock);

        assertThat(tokens.verify(other.sign(TOKEN))).isEqualTo(new Verification(Status.INVALID, null));
        assertThat(other.verify(tokens.sign(TOKEN)).status()).isEqualTo(Status.INVALID);
    }

    @Test
    void aTokenSignedWithALongerKeyIsInvalidForAShorterOne() {
        AckTokens longer = new AckTokens(properties(true, "https://app.example.com",
                Base64.getEncoder().encodeToString(sequence(64, 1))), clock);

        assertThat(tokens.verify(longer.sign(TOKEN)).status()).isEqualTo(Status.INVALID);
    }

    @Test
    void aWrongVersionByteIsInvalidEvenWithAGoodMac() throws GeneralSecurityException {
        byte[] payload = Base64.getUrlDecoder().decode(tokens.sign(TOKEN).split("\\.")[0]);
        for (int version : new int[] {0, 2, 255}) {
            byte[] changed = payload.clone();
            changed[0] = (byte) version;
            assertThat(tokens.verify(join(changed, hmac(KEY_BYTES, changed))).status())
                    .as("version %d", version).isEqualTo(Status.INVALID);
        }
    }

    @Test
    void aWrongLengthIsInvalidEvenWithAGoodMac() throws GeneralSecurityException {
        byte[] payload = Base64.getUrlDecoder().decode(tokens.sign(TOKEN).split("\\.")[0]);
        byte[] shorter = Arrays.copyOf(payload, 72);
        byte[] longer = Arrays.copyOf(payload, 74);
        byte[] mac = hmac(KEY_BYTES, payload);

        assertThat(tokens.verify(join(shorter, hmac(KEY_BYTES, shorter))).status()).isEqualTo(Status.INVALID);
        assertThat(tokens.verify(join(longer, hmac(KEY_BYTES, longer))).status()).isEqualTo(Status.INVALID);
        assertThat(tokens.verify(join(payload, Arrays.copyOf(mac, 31))).status()).isEqualTo(Status.INVALID);
        assertThat(tokens.verify(join(payload, Arrays.copyOf(mac, 33))).status()).isEqualTo(Status.INVALID);
        assertThat(tokens.verify(join(new byte[0], mac)).status()).isEqualTo(Status.INVALID);
        assertThat(tokens.verify(join(payload, new byte[0])).status()).isEqualTo(Status.INVALID);
    }

    @Test
    void paddingExtraDotsAndMissingPartsAreInvalid() {
        String text = tokens.sign(URL_SAFE_TOKEN);
        assertThat(standardAlphabet(text)).isNotEqualTo(text);
        String[] parts = text.split("\\.");

        for (String bad : new String[] {
                parts[0] + "=." + parts[1],
                parts[0] + "." + parts[1] + "=",
                parts[0] + "==." + parts[1] + "=",
                text + ".",
                text + "." + parts[1],
                "." + text,
                parts[0] + ".." + parts[1],
                parts[0],
                parts[0] + ".",
                "." + parts[1],
                ".",
                "..",
                parts[1] + "." + parts[0],
                parts[0] + "." + parts[0],
                parts[0] + ":" + parts[1],
                " " + text,
                text + " ",
                text + "\n",
                standardAlphabet(text)}) {
            assertThat(tokens.verify(bad).status()).as("token %s", bad.length()).isEqualTo(Status.INVALID);
        }
    }

    @Test
    void standardBase64CharactersAreInvalid() {
        // The URL-safe alphabet only: a plus or a slash is a different alphabet, even where the bytes would match.
        String text = tokens.sign(URL_SAFE_TOKEN);
        assertThat(text).as("the token must hold both URL-safe characters").contains("-").contains("_");
        int substituted = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '-' || c == '_') {
                String standard = text.substring(0, i) + (c == '-' ? '+' : '/') + text.substring(i + 1);
                assertThat(standard).isNotEqualTo(text);
                assertThat(tokens.verify(standard).status()).as("position %d", i).isEqualTo(Status.INVALID);
                substituted++;
            }
        }
        assertThat(substituted).isGreaterThan(2);
    }

    @Test
    void aTokenThatCannotBeVerifiedIsInvalidAndLogsOnlyTheClassName(CapturedOutput output) {
        String text = tokens.sign(TOKEN);
        Clock broken = new Clock() {
            @Override
            public Instant instant() {
                throw new IllegalStateException("secret-clock-detail " + text);
            }

            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }
        };
        AckTokens faulty = new AckTokens(properties(true, "https://app.example.com", KEY), broken);

        assertThat(faulty.verify(text)).isEqualTo(new Verification(Status.INVALID, null));

        assertThat(output.getAll())
                .contains("alerts: could not check an acknowledge link (java.lang.IllegalStateException)")
                .doesNotContain("secret-clock-detail")
                .doesNotContain(text);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "a", "..", "not a token", "!!!.???", "\0.\0", "é.é", "<script>.</script>"})
    void textThatIsNotATokenIsInvalid(String text) {
        assertThat(tokens.verify(text)).isEqualTo(new Verification(Status.INVALID, null));
    }

    @Test
    void nullAndVeryLongInputAreInvalidAndDoNotThrow() {
        assertThat(tokens.verify(null)).isEqualTo(new Verification(Status.INVALID, null));
        assertThat(tokens.verify("A".repeat(1_000_000))).isEqualTo(new Verification(Status.INVALID, null));
        assertThat(tokens.verify("A".repeat(500_000) + "." + "A".repeat(500_000)).status()).isEqualTo(Status.INVALID);
        assertThat(tokens.verify(tokens.sign(TOKEN) + "A".repeat(10_000)).status()).isEqualTo(Status.INVALID);
    }

    @Test
    void linkJoinsTheBaseAndTheTokenWithOneSlash() {
        String token = tokens.sign(TOKEN);

        assertThat(tokens.link(TOKEN)).isEqualTo("https://app.example.com/ack/" + token);
        assertThat(linker("https://app.example.com/").link(TOKEN)).isEqualTo("https://app.example.com/ack/" + token);
        assertThat(linker("https://app.example.com///").link(TOKEN)).isEqualTo("https://app.example.com/ack/" + token);
        assertThat(linker("https://app.example.com/witnyx").link(TOKEN))
                .isEqualTo("https://app.example.com/witnyx/ack/" + token);
        assertThat(linker("https://app.example.com/witnyx/").link(TOKEN))
                .isEqualTo("https://app.example.com/witnyx/ack/" + token);
        assertThat(linker("http://127.0.0.1:8080").link(TOKEN)).isEqualTo("http://127.0.0.1:8080/ack/" + token);
    }

    @Test
    void theTokenInALinkVerifies() {
        String link = tokens.link(TOKEN);

        assertThat(tokens.verify(link.substring(link.lastIndexOf("/ack/") + "/ack/".length())).token())
                .isEqualTo(TOKEN);
    }

    @Test
    void withAlertsOffSignAndLinkRefuseAndVerifyIsInvalid() {
        AckTokens off = new AckTokens(properties(false, "", ""), clock);
        String signedElsewhere = tokens.sign(TOKEN);

        assertThatThrownBy(() -> off.sign(TOKEN)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> off.link(TOKEN)).isInstanceOf(IllegalStateException.class);
        assertThat(off.verify(signedElsewhere)).isEqualTo(new Verification(Status.INVALID, null));
        assertThat(off.verify(null).status()).isEqualTo(Status.INVALID);
    }

    @Test
    void withAlertsOffAKeyThatIsSetIsNotUsed() {
        AckTokens off = new AckTokens(properties(false, "", KEY), clock);

        assertThatThrownBy(() -> off.sign(TOKEN)).isInstanceOf(IllegalStateException.class);
        assertThat(off.verify(tokens.sign(TOKEN)).status()).isEqualTo(Status.INVALID);
    }

    @Test
    void signingRefusesAnIncompleteToken() {
        assertThatThrownBy(() -> tokens.sign(null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> tokens.sign(new AckToken(null, FINDING, IDENTITY, MESSAGE, EXPIRES)))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> tokens.sign(new AckToken(TENANT, FINDING, IDENTITY, MESSAGE, null)))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void noFailureMessageHoldsTheKeyOrAToken() {
        String text = tokens.sign(TOKEN);
        AckTokens off = new AckTokens(properties(false, "", ""), clock);

        assertThatThrownBy(() -> off.sign(TOKEN)).satisfies(e -> assertThat(e.getMessage())
                .isEqualTo("witnyx.alerts has no acknowledge key").doesNotContain(text));
    }

    private AckTokens linker(String base) {
        return new AckTokens(properties(true, base, KEY), clock);
    }

    private static String standardAlphabet(String text) {
        return text.replace('-', '+').replace('_', '/');
    }

    private static AlertProperties properties(boolean enabled, String base, String key) {
        return new AlertProperties(enabled, enabled ? "alerts@example.com" : "",
                base.isEmpty() ? null : URI.create(base), key, VALID_FOR, 24, 50);
    }

    private static byte[] sequence(int length, int start) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (start + i);
        }
        return bytes;
    }

    private static byte[] uuidBytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits())
                .array();
    }

    private static byte[] hmac(byte[] key, byte[] payload) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(payload);
    }

    private static String join(byte[] payload, byte[] mac) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString(payload) + "." + encoder.encodeToString(mac);
    }

    /** Another character of the URL-safe alphabet that differs from {@code c} in its lowest bit. */
    private static char neighbour(char c) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        return alphabet.charAt(alphabet.indexOf(c) ^ 1);
    }
}
