package com.matharis.crypto.cpace;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Initiator (the joining node, {@code J} in {@code security-model.md} §6.2) of
 * the CPace-X25519 handshake. Drives the {@code ke1} → {@code ke2} → {@code ke3}
 * exchange:
 *
 * <pre>{@code
 * CPaceInitiator init = CPace.initiator(prs, sid, channelId);
 * byte[] ke1 = init.createKe1();            // send to responder
 * // ... receive ke2 from responder ...
 * byte[] ke3 = init.processKe2(ke2);        // send ke3, mutually confirmed
 * byte[] kSession = init.sessionKey();      // 32-byte shared session key
 * }</pre>
 *
 * Instances are single-use and not thread-safe.
 */
public final class CPaceInitiator {

    private enum State { INIT, SENT_KE1, DONE }

    private final byte[] prs;
    private final byte[] sid;
    private final byte[] channelId;
    private final SecureRandom random;

    private State state = State.INIT;
    private byte[] scalar;
    private byte[] yInitiator;
    private byte[] sessionKey;
    private byte[] transcriptHash;

    CPaceInitiator(byte[] prs, byte[] sid, byte[] channelId, SecureRandom random) {
        this.prs = prs.clone();
        this.sid = sid.clone();
        this.channelId = channelId.clone();
        this.random = random;
    }

    /** Produce the first handshake message {@code ke1} (the initiator's point Y_i). */
    public byte[] createKe1() {
        if (state != State.INIT) {
            throw new CPaceException("createKe1 called in state " + state);
        }
        BigInteger generator = CPaceCore.generator(prs, channelId, sid);
        this.scalar = X25519.randomScalar(random);
        this.yInitiator = X25519.mult(scalar, generator);
        state = State.SENT_KE1;
        return yInitiator.clone();
    }

    /**
     * Consume the responder's {@code ke2} (its point Y_r and confirmation tag),
     * verify the responder, and return {@code ke3} (the initiator's confirmation
     * tag). On return the session key is available via {@link #sessionKey()}.
     *
     * @throws CPaceException if {@code ke2} is malformed or the responder's
     *                        confirmation fails (password mismatch / tampering)
     */
    public byte[] processKe2(byte[] ke2) {
        if (state != State.SENT_KE1) {
            throw new CPaceException("processKe2 called in state " + state);
        }
        if (ke2.length != X25519.U_COORD_LEN + CPaceCore.CONFIRM_TAG_LEN) {
            throw new CPaceException("malformed ke2: length " + ke2.length);
        }
        byte[] yResponder = Arrays.copyOfRange(ke2, 0, X25519.U_COORD_LEN);
        byte[] peerTag = Arrays.copyOfRange(ke2, X25519.U_COORD_LEN, ke2.length);

        byte[] shared = X25519.mult(scalar, yResponder);
        CPaceCore.Keys keys = CPaceCore.deriveKeys(shared, sid, yInitiator, yResponder);
        Bytes.wipe(scalar);
        scalar = null;

        if (!Bytes.constantTimeEquals(peerTag, keys.tagResponder)) {
            Bytes.wipe(keys.sessionKey);
            throw new CPaceException("responder key confirmation failed");
        }
        this.sessionKey = keys.sessionKey;
        this.transcriptHash = keys.transcriptHash;
        state = State.DONE;
        return keys.tagInitiator;
    }

    /** The 32-byte shared session key. Available only after {@link #processKe2(byte[])}. */
    public byte[] sessionKey() {
        requireDone();
        return sessionKey.clone();
    }

    /**
     * SHA-256 of the handshake transcript, bound by both confirmation tags.
     * Callers (e.g. the Axion bootstrap proof) sign over this value.
     */
    public byte[] transcriptHash() {
        requireDone();
        return transcriptHash.clone();
    }

    private void requireDone() {
        if (state != State.DONE) {
            throw new CPaceException("handshake not complete (state " + state + ")");
        }
    }
}
