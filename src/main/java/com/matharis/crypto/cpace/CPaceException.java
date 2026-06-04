package com.matharis.crypto.cpace;

/**
 * Thrown when a CPace handshake step fails: a malformed peer message, a failed
 * key-confirmation check, an out-of-order call, or a degenerate curve point.
 *
 * <p>A failed confirmation ({@link CPaceInitiator#processKe2(byte[])} /
 * {@link CPaceResponder#processKe3(byte[])}) means the two sides did not share
 * the same password — the session key MUST be discarded.
 */
public final class CPaceException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public CPaceException(String message) {
        super(message);
    }

    public CPaceException(String message, Throwable cause) {
        super(message, cause);
    }
}
