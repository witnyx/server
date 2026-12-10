package com.witnyx.cloud.crypto;

import java.util.HexFormat;

/** Lowercase hexadecimal, the only form hashes take in evidence. */
public final class Hex {

    private static final HexFormat LOWERCASE = HexFormat.of();

    private Hex() {
    }

    /** The bytes as lowercase hex, two characters per byte. */
    public static String of(byte[] bytes) {
        return LOWERCASE.formatHex(bytes);
    }

    /**
     * Parses even-length lowercase hex. Uppercase, odd lengths, prefixes and spaces are refused, so every
     * byte string has exactly one accepted spelling.
     */
    public static byte[] parse(String hex) {
        if (hex.length() % 2 != 0) {
            throw notHex();
        }
        for (int i = 0; i < hex.length(); i++) {
            char c = hex.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                throw notHex();
            }
        }
        return LOWERCASE.parseHex(hex);
    }

    private static IllegalArgumentException notHex() {
        return new IllegalArgumentException("not lowercase hex");
    }
}
