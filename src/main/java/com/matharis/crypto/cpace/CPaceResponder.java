package com.matharis.crypto.cpace;

import java.math.BigInteger;
import java.security.SecureRandom;

/**
 * Responder (the mediator, {@code N} in {@code security-model.md} §6.2) of the
 * CPace-X25519 handshake. Drives the {@code ke1} → {@code ke2} → {@code ke3}
 * exchange:
 *
 * <pre>{@code
 * CPaceResponder resp = CPace.responder(prs, sid, channelId);
 * // ... receive ke1 from initiator ...
 * byte[] ke2 = resp.processKe1(ke1);        // send ke2 to initiator
 * // ... receive ke3 from initiator ...
 * resp.processKe3(ke3);                     // verifies the initiator
 * byte[] kSession = resp.sessionKey();      // 32-byte shared session key
 * }</pre>
 *
 * Instances are single-use and not thread-safe.
 */
public final class CPaceResponder {

    private enum State { INIT, SENT_KE2, DONE }

    private final byte[] prs;
    private final byte[] sid;
    private final byte[] channelId;
    private final SecureRandom random;

    private State state = State.INIT;
    private byte[] sessionKey;
    private byte[] transcriptHash;
    private byte[] expectedInitiatorTag;

    CPaceResponder(byte[] prs, byte[] sid, byte[] channelId, SecureRandom random) {
        this.prs = prs.clone();
        this.sid = sid.clone();
        this.channelId = channelId.clone();
        this.random = random;
    }

    /**
     * Consume the initiator's {@code ke1} (its point Y_i) and return {@code ke2}
     * (the responder's point Y_r followed by the responder confirmation tag).
     * The session key is derived here but only released once {@link #processKe3}
     * has authenticated the initiator.
     *
     * @throws CPaceException if {@code ke1} is malformed
     */
    public byte[] processKe1(byte[] ke1) {
        if (state != State.INIT) {
            throw new CPaceException("processKe1 called in state " + state);
        }
        if (ke1.length != X25519.U_COORD_LEN) {
            throw new CPaceException("malformed ke1: length " + ke1.length);
        }
        byte[] yInitiator = ke1.clone();

        BigInteger generator = CPaceCore.generator(prs, channelId, sid);
        byte[] scalar = X25519.randomScalar(random);
        byte[] yResponder = X25519.mult(scalar, generator);
        byte[] shared = X25519.mult(scalar, yInitiator);
        Bytes.wipe(scalar);

        CPaceCore.Keys keys = CPaceCore.deriveKeys(shared, sid, yInitiator, yResponder);
        this.sessionKey = keys.sessionKey;
        this.transcriptHash = keys.transcriptHash;
        this.expectedInitiatorTag = keys.tagInitiator;
        state = State.SENT_KE2;

        return Bytes.concat(yResponder, keys.tagResponder);
    }

    /**
     * Verify the initiator's {@code ke3} confirmation tag. On success the
     * session key becomes available via {@link #sessionKey()}.
     *
     * @throws CPaceException if {@code ke3} is malformed or the initiator's
     *                        confirmation fails (password mismatch / tampering)
     */
    public void processKe3(byte[] ke3) {
        if (state != State.SENT_KE2) {
            throw new CPaceException("processKe3 called in state " + state);
        }
        if (!Bytes.constantTimeEquals(ke3, expectedInitiatorTag)) {
            Bytes.wipe(sessionKey);
            sessionKey = null;
            throw new CPaceException("initiator key confirmation failed");
        }
        state = State.DONE;
    }

    /** The 32-byte shared session key. Available only after {@link #processKe3(byte[])}. */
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
