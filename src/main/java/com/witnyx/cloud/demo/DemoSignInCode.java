package com.witnyx.cloud.demo;

import org.jspecify.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * The demo's one guard: a code of 24 random characters, made at each start and held only in memory (plan M9c, ruling
 * M9c-3). It is the one secret the server writes to its log, and only in the demo, as {@link #logLine()}.
 * {@link #toString()} never shows it.
 */
public final class DemoSignInCode {

    /** The symbols of a code: no {@code 0}, {@code 1}, {@code l} or {@code o}, so a person can copy it. */
    public static final String ALPHABET = "23456789abcdefghijkmnpqrstuvwxyz";

    /** The characters of a code: 24 of 32 symbols, 120 bits. */
    public static final int LENGTH = 24;

    private final String value;

    private DemoSignInCode(String value) {
        this.value = value;
    }

    /** A new code from {@code random}. */
    public static DemoSignInCode random(SecureRandom random) {
        StringBuilder code = new StringBuilder(LENGTH);
        for (int i = 0; i < LENGTH; i++) {
            code.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
        }
        return new DemoSignInCode(code.toString());
    }

    /** True when {@code candidate}, stripped and lower-cased, is the code; compared in constant time. */
    public boolean matches(@Nullable String candidate) {
        if (candidate == null) {
            return false;
        }
        byte[] given = candidate.strip().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(given, value.getBytes(StandardCharsets.UTF_8));
    }

    /** The one log line that shows the code, written once at each start. */
    public String logLine() {
        return "demo: sign in with code " + value;
    }

    /** The code itself, for tests in this package. */
    String value() {
        return value;
    }

    @Override
    public String toString() {
        return "DemoSignInCode[hidden]";
    }
}
