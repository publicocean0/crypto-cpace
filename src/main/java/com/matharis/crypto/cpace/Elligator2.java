package com.matharis.crypto.cpace;

import java.math.BigInteger;

/**
 * Elligator2 hash-to-curve for Curve25519, returning the Montgomery
 * <em>u</em>-coordinate of the mapped point.
 *
 * <p>Implements {@code map_to_curve_elligator2} from RFC 9380 §6.7.1 with the
 * curve25519 parameters {@code A = 486662}, {@code B = 1}, non-square
 * {@code Z = 2} over the field {@code GF(2^255 - 19)}. Only the u-coordinate is
 * computed: CPace-X25519 feeds the generator point into the Montgomery ladder
 * (X25519), which operates on u-coordinates alone, so the y-coordinate and its
 * sign are irrelevant. Cofactor clearing is handled by X25519 scalar clamping.
 */
final class Elligator2 {

    /** Curve25519 field prime p = 2^255 - 19. */
    static final BigInteger P =
            BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    private static final BigInteger A = BigInteger.valueOf(486662);
    private static final BigInteger Z = BigInteger.TWO;
    private static final BigInteger P_MINUS_1 = P.subtract(BigInteger.ONE);
    /** Exponent (p-1)/2 for the Legendre symbol. */
    private static final BigInteger LEGENDRE_EXP =
            P_MINUS_1.divide(BigInteger.TWO);

    private Elligator2() {
    }

    /**
     * Map a field element {@code u} to a Curve25519 Montgomery u-coordinate.
     *
     * @param u field element in {@code [0, p)}
     * @return the u-coordinate of a point on Curve25519, in {@code [0, p)}
     */
    static BigInteger mapToU(BigInteger u) {
        // tv1 = Z * u^2
        BigInteger tv1 = Z.multiply(u.multiply(u).mod(P)).mod(P);
        // if tv1 == -1 (== p-1) then tv1 = 0  (avoids division by zero below)
        if (tv1.equals(P_MINUS_1)) {
            tv1 = BigInteger.ZERO;
        }
        // x1 = -A / (1 + tv1)
        BigInteger denom = tv1.add(BigInteger.ONE).mod(P);
        BigInteger x1 = A.negate().mod(P).multiply(inv0(denom)).mod(P);
        // gx1 = x1^3 + A*x1^2 + x1
        BigInteger x1sq = x1.multiply(x1).mod(P);
        BigInteger gx1 = x1sq.multiply(x1).mod(P)               // x1^3
                .add(A.multiply(x1sq).mod(P))                   // + A x1^2
                .add(x1)                                        // + x1
                .mod(P);
        // x2 = -x1 - A
        BigInteger x2 = x1.negate().subtract(A).mod(P);
        // select x1 when gx1 is a square, else x2 (the point lands on the curve)
        return isSquare(gx1) ? x1 : x2;
    }

    /** inv0(0) = 0, otherwise the modular inverse mod p. */
    private static BigInteger inv0(BigInteger v) {
        if (v.signum() == 0) {
            return BigInteger.ZERO;
        }
        return v.modInverse(P);
    }

    /** Quadratic-residue test via the Legendre symbol; 0 counts as a square. */
    private static boolean isSquare(BigInteger v) {
        if (v.signum() == 0) {
            return true;
        }
        return v.modPow(LEGENDRE_EXP, P).equals(BigInteger.ONE);
    }
}
