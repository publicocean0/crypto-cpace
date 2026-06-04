package com.matharis.crypto.cpace;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.interfaces.XECPrivateKey;
import java.security.interfaces.XECPublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import javax.crypto.KeyAgreement;

/**
 * Thin wrapper over the JDK XDH provider exposing the two X25519 operations
 * CPace needs: scalar multiplication of an arbitrary u-coordinate by a secret
 * scalar. The scalar is clamped internally by the provider per RFC 7748, which
 * also clears the cofactor.
 */
final class X25519 {

    static final int SCALAR_LEN = 32;
    static final int U_COORD_LEN = 32;

    private X25519() {
    }

    /** A freshly generated, unclamped 32-byte scalar (clamping happens in {@link #mult}). */
    static byte[] randomScalar(SecureRandom random) {
        byte[] scalar = new byte[SCALAR_LEN];
        random.nextBytes(scalar);
        return scalar;
    }

    /**
     * Compute the u-coordinate of {@code [scalar] * P}, where {@code P} is the
     * point with the given u-coordinate.
     *
     * @param scalar 32-byte secret scalar (clamped internally)
     * @param uCoordinate the base point's u-coordinate in {@code [0, p)}
     * @return 32-byte little-endian u-coordinate of the product
     * @throws CPaceException if the result is the all-zero (low-order) point
     */
    static byte[] mult(byte[] scalar, BigInteger uCoordinate) {
        try {
            KeyFactory kf = KeyFactory.getInstance("XDH");
            XECPrivateKey priv = (XECPrivateKey) kf.generatePrivate(
                    new XECPrivateKeySpec(NamedParameterSpec.X25519, scalar.clone()));
            XECPublicKey pub = (XECPublicKey) kf.generatePublic(
                    new XECPublicKeySpec(NamedParameterSpec.X25519, uCoordinate));
            KeyAgreement ka = KeyAgreement.getInstance("XDH");
            ka.init(priv);
            ka.doPhase(pub, true);
            byte[] result = ka.generateSecret();
            if (isAllZero(result)) {
                throw new CPaceException("X25519 produced a low-order (zero) point");
            }
            return result;
        } catch (GeneralSecurityException e) {
            throw new CPaceException("X25519 scalar multiplication failed", e);
        }
    }

    /** Convenience overload taking a little-endian u-coordinate. */
    static byte[] mult(byte[] scalar, byte[] uCoordinateLe) {
        return mult(scalar, Bytes.leToBigInteger(uCoordinateLe));
    }

    private static boolean isAllZero(byte[] b) {
        int acc = 0;
        for (byte x : b) {
            acc |= x;
        }
        return acc == 0;
    }
}
