package com.matharis.crypto.cpace;

import java.security.SecureRandom;

/**
 * Entry point for the CPace-X25519 balanced PAKE.
 *
 * <p>CPace lets two parties that share a low-entropy secret (a password, a
 * pre-shared registration token, …) derive a strong 256-bit session key over an
 * untrusted channel, such that an active attacker learns nothing beyond a single
 * online password guess per run. This implementation adds explicit mutual key
 * confirmation, so a wrong password is detected (as a {@link CPaceException}) at
 * the end of the handshake rather than surfacing as a silent key mismatch.
 *
 * <p>The three messages map to {@code security-model.md} §6.2:
 * {@code ke1} = {@code BootstrapHello}, {@code ke2} = {@code BootstrapResponse},
 * {@code ke3} = {@code BootstrapConfirm}.
 *
 * <h2>Inputs</h2>
 * <ul>
 *   <li>{@code prs} — the password-related string shared out of band (in Axion,
 *       the bootstrap {@code registerSecret}).</li>
 *   <li>{@code sid} — a session identifier, fresh per handshake; both parties
 *       MUST use the same value.</li>
 *   <li>{@code channelId} — a channel-binding identifier (in Axion, the
 *       {@code clusterId}); binds the session to its context.</li>
 * </ul>
 *
 * <p>Both roles run on the JDK XDH provider with no third-party dependencies.
 */
public final class CPace {

    private CPace() {
    }

    /** Create an initiator using a fresh {@link SecureRandom}. */
    public static CPaceInitiator initiator(byte[] prs, byte[] sid, byte[] channelId) {
        return initiator(prs, sid, channelId, new SecureRandom());
    }

    /** Create an initiator with a caller-supplied source of randomness. */
    public static CPaceInitiator initiator(byte[] prs, byte[] sid, byte[] channelId, SecureRandom random) {
        return new CPaceInitiator(prs, sid, channelId, random);
    }

    /** Create a responder using a fresh {@link SecureRandom}. */
    public static CPaceResponder responder(byte[] prs, byte[] sid, byte[] channelId) {
        return responder(prs, sid, channelId, new SecureRandom());
    }

    /** Create a responder with a caller-supplied source of randomness. */
    public static CPaceResponder responder(byte[] prs, byte[] sid, byte[] channelId, SecureRandom random) {
        return new CPaceResponder(prs, sid, channelId, random);
    }
}
