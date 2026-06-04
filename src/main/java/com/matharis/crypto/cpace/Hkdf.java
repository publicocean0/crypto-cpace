package com.matharis.crypto.cpace;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * HKDF and HMAC over SHA-512 (RFC 5869), JDK-only. CPace key derivation feeds
 * the 64-byte transcript hash through {@link #expand} to obtain the session key
 * and the two confirmation MAC keys.
 */
final class Hkdf {

    private static final String HMAC_SHA512 = "HmacSHA512";
    private static final int HASH_LEN = 64;

    private Hkdf() {
    }

    /** HMAC-SHA512(key, data). */
    static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_SHA512);
            mac.init(new SecretKeySpec(key, HMAC_SHA512));
            return mac.doFinal(data);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HMAC-SHA512 unavailable", e);
        }
    }

    /**
     * HKDF-Expand (RFC 5869 §2.3). {@code prk} must be a pseudo-random key of at
     * least {@code HashLen} bytes; CPace passes the 64-byte transcript hash.
     */
    static byte[] expand(byte[] prk, String info, int length) {
        if (length > 255 * HASH_LEN) {
            throw new IllegalArgumentException("HKDF length too large: " + length);
        }
        byte[] infoBytes = info.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream t = new ByteArrayOutputStream();
        ByteArrayOutputStream okm = new ByteArrayOutputStream();
        byte[] prev = new byte[0];
        int counter = 1;
        while (okm.size() < length) {
            t.reset();
            t.writeBytes(prev);
            t.writeBytes(infoBytes);
            t.write(counter & 0xFF);
            prev = hmac(prk, t.toByteArray());
            okm.writeBytes(prev);
            counter++;
        }
        byte[] full = okm.toByteArray();
        byte[] out = new byte[length];
        System.arraycopy(full, 0, out, 0, length);
        return out;
    }
}
