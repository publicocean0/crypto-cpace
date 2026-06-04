package com.matharis.crypto.cpace;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

/**
 * Shared CPace-X25519 primitives used by both handshake roles: generator
 * derivation (hash-to-curve over the password / channel identifier / session
 * id) and the transcript-bound key schedule (intermediate session key, session
 * key, and the two explicit-confirmation MAC tags).
 *
 * <p>The byte encodings here are internally consistent across initiator and
 * responder — the only interoperability requirement — and follow the structure
 * of {@code draft-irtf-cfrg-cpace}: a domain-separated, length-prefixed
 * generator string mapped through Elligator2, and an ISK hashed over the
 * ordered transcript {@code (sid, Y_initiator, Y_responder)} together with the
 * X25519 shared secret.
 */
final class CPaceCore {

    /** Domain-separation identifier for the generator string. */
    private static final byte[] DSI_GENERATOR = "CPace255".getBytes(StandardCharsets.US_ASCII);
    /** Domain-separation identifier for the intermediate-session-key hash. */
    private static final byte[] DSI_ISK = "CPace255-ISK-axion-v1".getBytes(StandardCharsets.US_ASCII);

    private static final String INFO_SESSION_KEY = "axion-cpace-v1 session-key";
    private static final String INFO_CONFIRM_INITIATOR = "axion-cpace-v1 confirm-initiator";
    private static final String INFO_CONFIRM_RESPONDER = "axion-cpace-v1 confirm-responder";

    static final int SESSION_KEY_LEN = 32;
    static final int CONFIRM_TAG_LEN = 32;

    private CPaceCore() {
    }

    /**
     * Derive the CPace generator point's u-coordinate from the password-related
     * string {@code prs}, the channel identifier {@code ci} and the session id
     * {@code sid}.
     */
    static BigInteger generator(byte[] prs, byte[] ci, byte[] sid) {
        byte[] genString = Bytes.concat(
                DSI_GENERATOR,
                Bytes.lv(prs),
                Bytes.lv(ci),
                Bytes.lv(sid));
        byte[] h = Bytes.sha512(genString);
        BigInteger u = Bytes.leToBigInteger(h).mod(Elligator2.P);
        return Elligator2.mapToU(u);
    }

    /**
     * Run the key schedule from the X25519 shared secret and the ordered
     * transcript. {@code sharedSecret} is consumed (zeroized) before returning.
     */
    static Keys deriveKeys(byte[] sharedSecret, byte[] sid, byte[] yInitiator, byte[] yResponder) {
        byte[] transcript = Bytes.concat(
                Bytes.lv(sid),
                Bytes.lv(yInitiator),
                Bytes.lv(yResponder));

        byte[] isk = Bytes.sha512(Bytes.concat(DSI_ISK, Bytes.lv(sharedSecret), transcript));
        try {
            byte[] sessionKey = Hkdf.expand(isk, INFO_SESSION_KEY, SESSION_KEY_LEN);
            byte[] macInitiator = Hkdf.expand(isk, INFO_CONFIRM_INITIATOR, 32);
            byte[] macResponder = Hkdf.expand(isk, INFO_CONFIRM_RESPONDER, 32);
            byte[] tagInitiator = truncate(Hkdf.hmac(macInitiator, transcript), CONFIRM_TAG_LEN);
            byte[] tagResponder = truncate(Hkdf.hmac(macResponder, transcript), CONFIRM_TAG_LEN);
            byte[] transcriptHash = Bytes.sha256(transcript);
            Bytes.wipe(macInitiator);
            Bytes.wipe(macResponder);
            return new Keys(sessionKey, tagInitiator, tagResponder, transcriptHash);
        } finally {
            Bytes.wipe(isk);
            Bytes.wipe(sharedSecret);
        }
    }

    private static byte[] truncate(byte[] value, int length) {
        byte[] out = new byte[length];
        System.arraycopy(value, 0, out, 0, length);
        return out;
    }

    /** Immutable bundle produced by the key schedule. */
    static final class Keys {
        final byte[] sessionKey;
        final byte[] tagInitiator;
        final byte[] tagResponder;
        final byte[] transcriptHash;

        Keys(byte[] sessionKey, byte[] tagInitiator, byte[] tagResponder, byte[] transcriptHash) {
            this.sessionKey = sessionKey;
            this.tagInitiator = tagInitiator;
            this.tagResponder = tagResponder;
            this.transcriptHash = transcriptHash;
        }
    }
}
