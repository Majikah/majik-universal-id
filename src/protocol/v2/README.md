# MUID protocol V2

MUID V2 is an independent binary artifact protocol. It is not a reinterpretation
of historical identity v1/v2 records or the V1 container/payload.

## Implemented in this revision

- A version-2 outer container with a strict 10-byte header and one bounded CBOR
  payload.
- A version-2 key-set schema using registered Majik Key namespaces. The
  X25519 identity key anchors the existing Majik Key fingerprint; signer
  algorithms are selected by the embedded Majik Signature V2 record.
- A complete Majik Signature V2 identity-attestation record, embedded as its
  own CBOR byte string. The record's declared hash algorithm is honored.
- A domain-separated, length-prefixed identity transcript. Its content hash
  commits to the identity ID, normalized public-key registry, and encrypted
  private-info envelope.
- Strict framing, CBOR, key-set, signature-record, digest-binding and plaintext
  rejection checks.

The private-info subdocument remains MajikEnvelope v3 in this revision. That
envelope has its own schema and cryptographic profile; MUID V2 does not claim
that the envelope's ML-KEM-768 encryption is algorithm-agile.

## API

Import the versioned surface explicitly:

```typescript
import {
  MajikUniversalIDMUIDV2,
  buildMUIDV2IdentityTranscript,
} from "@majikah/majik-universal-id/v2";
```

Create a key set, build the canonical transcript, sign it with
`MajikSignature.v2`, and pass the resulting record to
`MajikUniversalIDMUIDV2.fromDocument()`. The artifact API can parse, inspect,
serialize and cryptographically verify its self-contained attestation.

## Trust boundary

Successful parsing establishes structural consistency and verifies that the
signature record's content hash commits to the canonical transcript. The
explicit `verifyIdentityAttestation()` method verifies the signature against
the public keys carried by the artifact. Neither step proves who controls
those keys. Applications must bind the signer fingerprint and key material to
an independently trusted account or identity source.

This initial V2 implementation is the wire-artifact layer. The existing
`MajikUniversalID` lifecycle, compact database projection, bundle adapter,
and default creation path remain on protocol V1 until a separate integration
step completes and validates the domain-level migration.
