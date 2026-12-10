package com.witnyx.cloud.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** SHA-256, the hash of evidence entries, artefacts and anchors. */
public final class Sha256 {

    private Sha256() {
    }

    /** The 32-byte SHA-256 digest of {@code data}. */
    public static byte[] digest(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("this Java runtime has no SHA-256", e);
        }
    }

    /** The SHA-256 digest of {@code data} as 64 lowercase hex characters. */
    public static String hex(byte[] data) {
        return Hex.of(digest(data));
    }

    /** True for exactly 64 lowercase hex characters, the only accepted spelling of a SHA-256 value. */
    public static boolean isHex(String s) {
        if (s == null || s.length() != 64) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }
}
