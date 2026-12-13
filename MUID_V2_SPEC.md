# Majik Universal ID Binary Format — Protocol V2

**Status:** Implemented wire-artifact profile  
**Container version:** 2  
**CBOR payload version:** 2  
**Media type:** `application/vnd.majikah.muid`  
**Extension:** `.muid`

This document specifies the MUID V2 binary artifact layer. MUID protocol
version, container version, payload version, key-set schema version, Majik
Signature record version, and MajikEnvelope version are independently
versioned values. A V2 parser MUST NOT guess or downgrade to another version.

## 1. Container framing

The MUID V2 header is 10 bytes. All multi-byte integers are unsigned
big-endian.

| Offset | Length | Field | V2 value |
|---:|---:|---|---|
| 0 | 4 | Magic | ASCII `MUID` |
| 4 | 1 | Container version | `0x02` |
| 5 | 1 | Reserved flags | `0x00` |
| 6 | 4 | CBOR payload length | Payload byte length |
| 10 | Variable | CBOR payload | Exactly one CBOR data item |

The declared payload length MUST be non-zero, no greater than 16 MiB, and
exactly equal to the number of bytes after the header. Trailing bytes are
forbidden. Readers reject wrong magic, unsupported versions, non-zero flags,
truncated input, mismatched lengths, oversized files, malformed CBOR, and
trailing CBOR data.

V1 and V2 share the magic, media type and file extension. The version byte is
authoritative. A V1 parser rejects a V2 artifact and a V2 parser rejects V1.

## 2. V2 CBOR payload

The root map contains:

| Field | Required | Meaning |
|---|---|---|
| `version` | Yes | Integer `2` |
| `id` | Yes | Non-empty bounded MUID identity identifier |
| `userId` | Yes | MajikUser account identifier |
| `accountId` | Yes | Majikah tenant/account scope |
| `username` | Yes | Username string or CBOR null |
| `createdAt` | Yes | Canonical ISO 8601 creation timestamp |
| `signingKey` | Yes | V2 namespaced public-key registry |
| `signature` | Yes | Majik Signature V2 record encoded as a CBOR byte string |
| `privateInfo` | No | Encrypted MajikEnvelope v3 |

Cryptographic byte values are CBOR byte strings, not Base64 text. The V2
signature record is stored as an opaque CBOR byte string and decoded only by
Majik Signature's V2 parser. This preserves Majik Signature's own schema and
validation rules instead of duplicating them in MUID.

## 3. V2 signing-key registry

`signingKey` contains:

- `version: 2`
- `fingerprint`: raw 32-byte Majik Key fingerprint
- `keysVersion`: positive uint32 registry revision
- `keys`: array of `{ id, publicKey }` entries

Every `id` MUST be a registered `KeyId` from `@majikah/majik-key`.
Duplicate identifiers are forbidden. Keys are normalized into ordinal
identifier order. Public-key values MUST be non-empty and no larger than
16 KiB. The registry is limited to 64 entries.

The registry MUST contain `classic:x25519`. Its public key is exactly 32
bytes, and the fingerprint MUST equal SHA-256 of that public key. This retains
the established Majik Key identity fingerprint. Other registered public-key
entries are not fixed to the four-key V1 profile.

The signature record's signer key subset MUST exist in this registry with
identical public-key bytes. The signature's signer fingerprint MUST match
the registry fingerprint. The registry may carry additional keys, including
encryption keys, which are not used by the attestation.

Registration in Majik Key's `KeyId` namespace is a naming guarantee, not a
claim that every registered algorithm is implemented or enabled in the
current runtime. Algorithm availability and policy are enforced by the
Majik Signature and Majik Key registries.

## 4. Majik Signature V2 attestation

The `signature` field is a CBOR byte string containing exactly one
Majik Signature V2 record. The record MUST declare `version: 2` and
`payloadVersion: 2`; migrated V1 payloads are not valid MUID V2
attestations.

The record supplies its own signer fingerprint, algorithm-specific public-key
entries and signatures, content hash with a registered namespaced hash
algorithm, timestamp and optional signed metadata.

MUID MUST validate the record with `MajikSignatureRecordV2.fromCBOR()`.
The record's embedded signer-key entries MUST match the corresponding
`signingKey.keys` entries. Its signer fingerprint MUST match
`signingKey.fingerprint`.

The signature record's `contentHash` MUST equal the selected MajikHash digest
of the canonical identity transcript in section 5. The hash algorithm is
selected by the record and MUST be registered by Majik Signature. There is no
implicit SHA-256/SHA3 fallback.

## 5. Canonical identity transcript

The signed transcript does not depend on JSON property order or CBOR map
ordering. Every variable-length byte string is prefixed by an unsigned
32-bit big-endian byte length.

The transcript is the concatenation of:

1. UTF-8 domain separator `majik-universal-id-identity-v2\\0`;
2. length-prefixed UTF-8 identity `id`;
3. length-prefixed UTF-8 MajikUser identifier `userId`;
4. length-prefixed UTF-8 tenant/account scope `accountId`;
5. username marker: `0x00` for null, or `0x01` followed by a
   length-prefixed UTF-8 username;
6. length-prefixed UTF-8 canonical ISO 8601 `createdAt`;
7. length-prefixed raw 32-byte signing-key fingerprint;
8. unsigned uint32 `keysVersion`;
9. unsigned uint32 number of key entries;
10. each key entry, sorted by ordinal `id`, as length-prefixed UTF-8 `id`
    followed by length-prefixed raw public-key bytes;
11. private-info marker: `0x00` when absent or `0x01` when present.

When private info is present, append:

1. uint32 envelope version (currently 3);
2. length-prefixed raw envelope fingerprint;
3. length-prefixed IV;
4. length-prefixed ciphertext (including its authentication tag);
5. payload discriminator `0x01` for single-recipient or `0x02` for
   group-recipient payload.

For single-recipient payloads, append the length-prefixed ML-KEM ciphertext.
For group-recipient payloads, append uint32 recipient count followed by each
recipient sorted by raw fingerprint bytes, each as length-prefixed fingerprint,
ML-KEM ciphertext, and encrypted AES key.

MUID V2 computes the record content hash over these transcript bytes using the
algorithm declared by the Majik Signature V2 record. A mismatch is a
structural-integrity error and MUST be rejected before signature verification.

## 6. Private information

This V2 revision carries encrypted MajikEnvelope v3. It preserves the
existing single- and group-recipient envelope shapes and their ML-KEM-768
profile. The V2 adapter rejects any own `plaintext` property; decrypted private
information is never encoded.

The envelope fingerprint MUST match `signingKey.fingerprint`. The private
envelope format is separately versioned. A future envelope profile requires
an explicit supported envelope version and a protocol update; it MUST NOT be
inferred from byte lengths.

## 7. Security limits and trust

- Maximum complete artifact size: 16 MiB + 10-byte header.
- Maximum key entries: 64.
- Maximum public-key byte string: 16 KiB.
- Maximum embedded Majik Signature V2 CBOR record: 2 MiB.
- CBOR depth and item limits use the shared bounded MUID CBOR scanner.
- Private signing keys and decrypted personal information MUST NOT appear in
  an artifact.
- Parsing checks structure, canonical transcript binding, and cross-field
  consistency. It does not itself establish external identity trust.
- `verifyIdentityAttestation()` verifies against the public keys embedded in
  the artifact. An application MUST additionally compare the signer
  fingerprint and relevant keys with an independently trusted identity
  source before treating the identity as trusted.

## 8. Domain integration and V1 compatibility

The package root now defaults to the V2 domain facade:

- `MajikUniversalID.create()` creates a V2-attested identity.
- New content and file-signing calls use Majik Signature V2.
- `toBundle()` emits bundle version 2, containing a compact database
  projection and the complete V2 `.muid` artifact.
- `fromJSON()` and `fromBundle()` verify the V2 artifact and cross-check its
  identity claims against the compatibility projection before returning an
  identity.
- V2 mutations that change signed identity claims or the key registry create
  and verify a replacement V2 attestation before committing the new state.

The V2 full-JSON compatibility shape retains the legacy profile and
verification metadata needed by existing integrations. Its
`compatibility_signature_v1` field is explicitly a Signature V1 bridge; the
V2 artifact in `muid_v2` is authoritative for the V2 key registry, encrypted
private-info and identity attestation. The V2 JSON projection does not duplicate
the full key set or encrypted envelope.

The frozen V1 domain model, historical `identity_version: 1` and
`identity_version: 2` records, Signature V1 attestations, container V1 and
payload V1 remain available through `@majikah/majik-universal-id/v1` and the
`MajikUniversalIDV1` / `MajikUniversalIDMUIDV1` exports. The root facade
continues to load V1 full JSON and version-1 bundles without silently migrating
or re-signing them.

