package com.matharis.crypto.cpace;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class CPaceTest {

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static final byte[] PRS = b("correct horse battery staple");
    private static final byte[] SID = b("session-id-0001");
    private static final byte[] CI = b("axion-cluster-42");

    @Test
    void successfulHandshakeYieldsEqualSessionKeys() {
        CPaceInitiator init = CPace.initiator(PRS, SID, CI);
        CPaceResponder resp = CPace.responder(PRS, SID, CI);

        byte[] ke1 = init.createKe1();
        byte[] ke2 = resp.processKe1(ke1);
        byte[] ke3 = init.processKe2(ke2);
        resp.processKe3(ke3);

        byte[] ik = init.sessionKey();
        byte[] rk = resp.sessionKey();

        assertEquals(32, ik.length, "session key must be 256-bit");
        assertArrayEquals(ik, rk, "both parties must derive the same session key");
        assertArrayEquals(init.transcriptHash(), resp.transcriptHash(),
                "transcript hashes must match");
        assertEquals(32, init.transcriptHash().length, "transcript hash is SHA-256");
    }

    @Test
    void independentRunsProduceDifferentKeys() {
        byte[] k1 = runOnce(PRS, SID, CI);
        byte[] k2 = runOnce(PRS, SID, CI);
        assertFalse(Arrays.equals(k1, k2),
                "fresh random scalars must yield different session keys");
    }

    @Test
    void wrongPasswordFailsConfirmation() {
        CPaceInitiator init = CPace.initiator(PRS, SID, CI);
        CPaceResponder resp = CPace.responder(b("wrong password"), SID, CI);

        byte[] ke1 = init.createKe1();
        byte[] ke2 = resp.processKe1(ke1);
        // Initiator detects the mismatch when checking the responder's tag.
        assertThrows(CPaceException.class, () -> init.processKe2(ke2));
    }

    @Test
    void mismatchedChannelIdFailsConfirmation() {
        CPaceInitiator init = CPace.initiator(PRS, SID, CI);
        CPaceResponder resp = CPace.responder(PRS, SID, b("different-cluster"));

        byte[] ke1 = init.createKe1();
        byte[] ke2 = resp.processKe1(ke1);
        assertThrows(CPaceException.class, () -> init.processKe2(ke2));
    }

    @Test
    void mismatchedSessionIdFailsConfirmation() {
        CPaceInitiator init = CPace.initiator(PRS, SID, CI);
        CPaceResponder resp = CPace.responder(PRS, b("other-sid"), CI);

        byte[] ke1 = init.createKe1();
        byte[] ke2 = resp.processKe1(ke1);
        assertThrows(CPaceException.class, () -> init.processKe2(ke2));
    }

    @Test
    void tamperedKe2IsRejected() {
        CPaceInitiator init = CPace.initiator(PRS, SID, CI);
        CPaceResponder resp = CPace.responder(PRS, SID, CI);

        byte[] ke1 = init.createKe1();
        byte[] ke2 = resp.processKe1(ke1);
        ke2[ke2.length - 1] ^= 0x01; // flip a bit in the responder's tag
        assertThrows(CPaceException.class, () -> init.processKe2(ke2));
    }

    @Test
    void tamperedKe3IsRejected() {
        CPaceInitiator init = CPace.initiator(PRS, SID, CI);
        CPaceResponder resp = CPace.responder(PRS, SID, CI);

        byte[] ke1 = init.createKe1();
        byte[] ke2 = resp.processKe1(ke1);
        byte[] ke3 = init.processKe2(ke2);
        ke3[0] ^= 0x01;
        assertThrows(CPaceException.class, () -> resp.processKe3(ke3));
    }

    @Test
    void malformedMessagesAreRejected() {
        CPaceResponder resp = CPace.responder(PRS, SID, CI);
        assertThrows(CPaceException.class, () -> resp.processKe1(new byte[16]));

        CPaceInitiator init = CPace.initiator(PRS, SID, CI);
        init.createKe1();
        assertThrows(CPaceException.class, () -> init.processKe2(new byte[10]));
    }

    @Test
    void outOfOrderCallsAreRejected() {
        CPaceInitiator init = CPace.initiator(PRS, SID, CI);
        assertThrows(CPaceException.class, init::sessionKey);
        assertThrows(CPaceException.class, () -> init.processKe2(new byte[64]));

        byte[] ke1 = init.createKe1();
        assertThrows(CPaceException.class, init::createKe1);

        CPaceResponder resp = CPace.responder(PRS, SID, CI);
        assertThrows(CPaceException.class, () -> resp.processKe3(new byte[32]));
        resp.processKe1(ke1);
        assertThrows(CPaceException.class, resp::sessionKey);
    }

    private static byte[] runOnce(byte[] prs, byte[] sid, byte[] ci) {
        CPaceInitiator init = CPace.initiator(prs, sid, ci);
        CPaceResponder resp = CPace.responder(prs, sid, ci);
        byte[] ke1 = init.createKe1();
        byte[] ke2 = resp.processKe1(ke1);
        byte[] ke3 = init.processKe2(ke2);
        resp.processKe3(ke3);
        return init.sessionKey();
    }
}
