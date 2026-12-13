# Majik Universal ID Binary Format (MUID)

**Status:** Initial protocol specification  
**Container version:** 1  
**CBOR payload version:** 1  
**Media type:** `application/vnd.majikah.muid`  
**Extension:** `.muid`

## 1. Purpose

MUID is a portable binary container for the cryptographic material associated
with one Majik Universal ID. The v1 document carries a namespaced public key
set, a compact Majik Signature identity attestation, and (when present) the
encrypted MajikEnvelope containing private personal information.

The container is independent of the `MajikUniversalID` domain class. Parsing
establishes structural validity only; applications must separately validate
identity hashes and cryptographic signatures before trusting the identity.

## 2. Container framing

All multi-byte integers are unsigned big-endian.

| Offset | Length | Field | v1 value |
|---:|---:|---|---|
| 0 | 4 | Magic | ASCII `MUID` |
| 4 | 1 | Container version | `0x01` |
| 5 | 1 | Reserved flags | `0x00` |
| 6 | 4 | CBOR payload length | Payload byte length |
| 10 | Variable | CBOR payload | Exactly one CBOR data item |

The fixed header length is 10 bytes. The declared payload length must be
non-zero, no greater than 16 MiB, and exactly equal to the number of bytes
following the header. Trailing bytes are forbidden.

Readers must reject incorrect magic, unsupported container versions,
non-zero reserved flags, truncated containers, mismatched lengths and
oversized inputs.

## 3. CBOR payload

The v1 root document contains:

| Field | Required | Meaning |
|---|---|---|
| `version` | Yes | CBOR payload schema version, currently 1 |
| `id` | Yes | MUID identity identifier |
| `signing_key` | Yes | Versioned namespaced public key set |
| `signature` | Yes | Compact hybrid identity signature |
| `private_info` | No | Encrypted MajikEnvelope v3 |

The CBOR map keys and descriptive identifiers remain text strings. Cryptographic
binary values are CBOR byte strings, not Base64 text.

### 3.1 signing_key

`signing_key` contains:

- `version: 1`
- `fingerprint`: raw 32-byte fingerprint
- `keysVersion`: positive uint32 revision for the identity's public-key set; starts at 1 and increments for each signed add, remove or update
- `keys`: array of `{ id, publicKey }` entries

Key identifiers use Majik Key's `family:name` namespace convention, for
example `classic:x25519`, `classic:ed25519`, `pq:ml-kem-768` and
`pq:ml-dsa-87`.

MUID v1 requires those four core key identifiers. Every key identifier must
be a value exported by `KeyId` from `@majikah/majik-key`; unknown namespace
strings are rejected even when they follow the `family:name` syntax. The
presence of a registered identifier does not mean its algorithm is enabled or
trusted. Domain-level mutation APIs accept only stored, implemented algorithms
that are not reserved or unsupported. Duplicate identifiers are rejected and
key entries are emitted in ordinal identifier order.

The identity-level `MajikUniversalID.addPublicKey()`,
`removePublicKey()` and `updatePublicKey()` methods require the currently
bound `MajikKey` to be unlocked. Each operation increments `keysVersion`,
recomputes the v2 identity commitment and verifies a new hybrid attestation
from the current bound signing keys before changing the in-memory identity.
The four core keys cannot be changed independently; use the key-rotation flow.
Removing an optional entry removes it from the MUID identity's published key
set, not from the underlying Majik Key account.

### 3.2 signature

`signature` is the compact Majik Signature representation. It does not embed
signer public keys; those are resolved from `signing_key`.

CBOR byte strings include:

- `signerId`: 32 bytes
- `contentHash`: 32 bytes
- `edSignature`: 64 bytes
- `mlDsaSignature`: 4,627 bytes for FIPS 204 ML-DSA-87
- Optional allowlist, version-chain and session-context hashes: 32 bytes each

Timestamp and advisory content-type fields remain text strings. Optional
properties are omitted when absent. The signer fingerprint must match
`signing_key.fingerprint`.

### 3.3 private_info

`private_info` is MajikEnvelope v3 converted to CBOR-native byte strings.

Single-recipient payload:

- `iv`: 12 bytes
- `ciphertext`: AES-GCM ciphertext including its authentication tag
- `mlKemCipherText`: 1,088-byte ML-KEM-768 encapsulation

Group-recipient payload:

- `iv`: 12 bytes
- `ciphertext`: AES-GCM ciphertext including its authentication tag
- `keys`: recipient entries containing a 32-byte fingerprint, 1,088-byte
  ML-KEM-768 encapsulation and 32-byte encrypted AES key

The envelope fingerprint must match the MUID key-set fingerprint. Recipient
entries must be unique and are emitted in fingerprint order.

The optional MajikEnvelope `plaintext` property and MUID's in-memory
`rehydrated` private-personal-information value are never encoded. The MUID
artifact contains encrypted private information only.

The `private_info` field may be absent for identities in the existing
pending-reverification state, before private information is re-encrypted under
the active key. The codec does not infer tier state; the domain layer validates
whether absence is allowed for a given identity.

## 4. Encoding and compatibility

MUID v1 uses ordinary CBOR maps and native byte strings through `cbor-x`.
The decoder accepts exactly one top-level CBOR data item and rejects trailing
CBOR items. The encoder enforces a 16 MiB payload limit.

The logical JSON types use Base64 for byte fields to interoperate with existing
Majik Envelope and Majik Signature APIs. Conversion to binary decodes those
values before CBOR encoding; conversion back re-encodes byte strings as
canonical padded Base64.

The codec normalizes key-entry ordering, but does not claim that the complete
CBOR output is RFC 8949 deterministic/canonical CBOR. Identity hashing and
signed canonical payloads must use their own explicitly specified canonical
construction and must not depend on incidental CBOR map ordering.

## 5. Security boundaries

- A valid header or successful CBOR parse does not make an identity trusted.
- The codec performs structural validation, not signature verification.
- Applications must verify identity hashes and the compact signature before
  trusting the document.
- The encrypted private envelope must be decrypted only with the intended
  Majik Key.
- No private signing key, KEM secret key or decrypted personal information may
  appear in a MUID artifact.
- Every public-key identifier must be registered in Majik Key's `KeyId`
  namespace. Registered-but-disabled algorithms may be represented in an
  imported artifact, but the mutation API only adds enabled stored algorithms.
  Unknown namespace strings are rejected by the parser.
- MUID files should be stored in private object storage and access-controlled
  by the application.

## 6. Versioning

Container version and payload version are independent:

- Header byte 4 selects container framing.
- Root CBOR `version` selects payload schema.

A reader must reject an unsupported container or payload version rather than
guessing a schema. Future incompatible wire changes require an explicit
version change. Optional additions within v1 must not reinterpret existing
fields.

## 7. Signature protocol compatibility

The MUID container/payload version and the historical identity version are
independent from the Majik Signature protocol version.

MUID identity v1 and v2 records produced by the 1.x SDK use the frozen Majik
Signature V1 record format for their identity attestations. The 1.x SDK may
depend on Majik Signature 2.x, but it must call the explicit V1 handler for
these existing record types. The default signing protocol of the dependency
must not implicitly change the MUID wire representation.

Readers must continue to verify existing MUID v1/v2 attestations using
Signature V1 semantics. A future MUID protocol may adopt Signature V2 only
with an explicit protocol/profile and payload-schema change.

## 8. Current implementation limits

- Maximum complete file size: 16 MiB + 10-byte header.
- Maximum key entries: 64.
- Maximum public-key byte string: 16 KiB.
- Maximum group recipients: 128.
- Maximum encrypted ciphertext byte string: 16 MiB.


## 9. MUID v2 identity and compact database projection

The binary container and CBOR payload remain at version 1. These versions
describe framing and the portable artifact schema; they are independent from
the identity hash/signature generation stored in the companion identity row.
A MUID payload can therefore carry a v2 identity attestation without changing
the container or payload version.

The compact database projection has compact_version: 1 and carries the
identity's non-cryptographic profile, verification state, settings, identity
coordinates, hash, and minimal key metadata (kdf_version and registered_at).
It deliberately omits:

- the compatibility signing_key projection;
- the namespaced signing_key_set;
- the full identity signature projection; and
- metadata.private.envelope.

The compact private field remains exactly { encrypted: true }. Decrypted
private information is never included. The omitted key set, compact hybrid
attestation, and encrypted private envelope are stored in the companion
.muid artifact. This split keeps large cryptographic values out of the
database row while keeping the identity record independently queryable.

## 10. Split persistence bundle

The SDK bundle shape is:

    interface MajikUniversalIDBundle {
      version: 1;
      compact: MajikUniversalIDCompactJSON;
      muid: Blob | Uint8Array | ArrayBuffer;
    }

Persist compact as the JSON/database record and muid as the complete binary
file in private object storage. The compact object is not a standalone
identity and must not be supplied to fromJSON(); use fromBundle() with both
components.

## 11. Bundle reconstruction and trust

fromBundle() parses the binary container, then cross-checks:

- compact identity ID against the CBOR document ID;
- compact X25519 public key against the namespaced key set;
- signature signer fingerprint against the key-set fingerprint;
- private-envelope presence and pending-reverification state; and
- the reconstructed compatibility key and signature projections.

It then verifies the identity integrity hash and hybrid identity attestation
before returning a trusted domain object. Legacy v1 identity hashes remain on
the existing v1 verification path; the bundle adapter does not silently
rewrite or upgrade a legacy identity hash. The original full JSON and Base64
APIs remain supported for legacy records.

The .muid parser itself remains structural-only. A successful parse does not
establish identity trust; callers should use the domain-level bundle
reconstruction API before relying on the identity.
