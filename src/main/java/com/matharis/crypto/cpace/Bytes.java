package com.matharis.crypto.cpace;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Internal byte-manipulation helpers: length-prefixed concatenation
 * ({@code lv}), constant-time comparison, little-endian field-element
 * conversion and zeroization. All methods are pure / side-effect free
 * except {@link #wipe(byte[])}.
 */
final class Bytes {

    private Bytes() {
    }

    /** Length-value encoding: 2-byte big-endian length prefix, then the bytes. */
    static byte[] lv(byte[] value) {
        int len = value.length;
        if (len > 0xFFFF) {
            throw new IllegalArgumentException("lv element too long: " + len);
        }
        byte[] out = new byte[2 + len];
        out[0] = (byte) ((len >>> 8) & 0xFF);
        out[1] = (byte) (len & 0xFF);
        System.arraycopy(value, 0, out, 2, len);
        return out;
    }

    /** Concatenate the given chunks into a single array. */
    static byte[] concat(byte[]... chunks) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] c : chunks) {
            out.writeBytes(c);
        }
        return out.toByteArray();
    }

    /** Concatenate already length-prefixed ({@link #lv}) chunks. */
    static byte[] lvCat(byte[]... values) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] v : values) {
            out.writeBytes(lv(v));
        }
        return out.toByteArray();
    }

    /** Constant-time equality. Returns false on length mismatch. */
    static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }

    /** Best-effort zeroization of sensitive material. */
    static void wipe(byte[] secret) {
        if (secret != null) {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /** Decode a 32-byte little-endian X25519 u-coordinate into a non-negative integer. */
    static BigInteger leToBigInteger(byte[] le) {
        byte[] be = new byte[le.length];
        for (int i = 0; i < le.length; i++) {
            be[i] = le[le.length - 1 - i];
        }
        return new BigInteger(1, be);
    }

    /** Encode a field element as a 32-byte little-endian array (X25519 wire form). */
    static byte[] bigIntegerToLe(BigInteger v) {
        byte[] be = v.toByteArray();
        // Strip a possible leading sign byte, left-pad / trim to 32 bytes.
        byte[] le = new byte[32];
        int copy = Math.min(be.length, 32);
        for (int i = 0; i < copy; i++) {
            le[i] = be[be.length - 1 - i];
        }
        return le;
    }

    static byte[] sha256(byte[] data) {
        return digest("SHA-256", data);
    }

    static byte[] sha512(byte[] data) {
        return digest("SHA-512", data);
    }

    private static byte[] digest(String algorithm, byte[] data) {
        try {
            return MessageDigest.getInstance(algorithm).digest(data);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(algorithm + " unavailable", e);
        }
    }
}
