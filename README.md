# crypto-cpace

Pure-Java **CPace-X25519** balanced PAKE (`draft-irtf-cfrg-cpace`), JDK-only,
no third-party runtime dependencies.

CPace lets two parties that share a low-entropy secret (a password, a
pre-shared registration token, …) derive a strong **256-bit session key** over
an untrusted channel, such that an active attacker learns nothing beyond a
single online password guess per protocol run. This implementation adds
**explicit mutual key confirmation**, so a wrong password surfaces as a
`CPaceException` at the end of the handshake instead of a silent key mismatch.

Originally specified for the Axion control plane bootstrap join-slot lifecycle
(`docs/design/security-model.md` §6.2); extracted here as a standalone,
reusable artifact.

## Coordinates

```xml
<dependency>
    <groupId>com.matharis</groupId>
    <artifactId>crypto-cpace</artifactId>
    <version>0.1.0</version>
</dependency>
```

## Design

- **Group**: Curve25519. Scalar multiplication uses the JDK `XDH` provider
  (X25519, RFC 7748); scalar clamping handles cofactor clearing.
- **Hash-to-curve**: Elligator2 (RFC 9380 §6.7.1), returning the Montgomery
  u-coordinate — the only component X25519 needs.
- **Hash / KDF**: SHA-512, HKDF-Expand and HMAC-SHA512 (RFC 5869).
- **Three messages** (mapping to the Axion bootstrap frames):
  | message | direction | content | Axion frame |
  |---|---|---|---|
  | `ke1` | initiator → responder | `Y_i` (32 B) | `BootstrapHello` |
  | `ke2` | responder → initiator | `Y_r` (32 B) ‖ responder tag (32 B) | `BootstrapResponse` |
  | `ke3` | initiator → responder | initiator tag (32 B) | `BootstrapConfirm` |
- **Outputs**: a 32-byte `sessionKey()` and a 32-byte `transcriptHash()`
  (SHA-256 of the transcript) for callers that bind external proofs to the PAKE
  run.

## Usage

```java
import com.matharis.crypto.cpace.*;

// shared out of band: prs (password), sid (per-run), channelId (e.g. clusterId)
CPaceInitiator init = CPace.initiator(prs, sid, channelId);
CPaceResponder resp = CPace.responder(prs, sid, channelId);

byte[] ke1 = init.createKe1();        // → send to responder
byte[] ke2 = resp.processKe1(ke1);    // → send to initiator
byte[] ke3 = init.processKe2(ke2);    // → send to responder (throws on mismatch)
resp.processKe3(ke3);                 // verifies the initiator (throws on mismatch)

byte[] kInit = init.sessionKey();     // equal to ...
byte[] kResp = resp.sessionKey();     // ... this 256-bit key
```

Sessions are single-use and not thread-safe. A failed confirmation means the
two sides did not share the same password — discard the session key.

## Build

```bash
mvn clean install      # Java 17+, runs the JUnit 5 test suite
```
