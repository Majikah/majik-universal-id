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
- `keysVersion`: positive integer for key-set/registry compatibility
- `keys`: array of `{ id, publicKey }` entries

Key identifiers use Majik Key's `family:name` namespace convention, for
example `classic:x25519`, `classic:ed25519`, `pq:ml-kem-768` and
`pq:ml-dsa-87`.

MUID v1 requires those four core key identifiers. Additional namespaced key
identifiers are allowed and preserved when structurally valid. Unknown
algorithms are not thereby declared supported or trusted. Known v1 core
algorithms have their public-key lengths enforced. Duplicate identifiers are
rejected and key entries are emitted in ordinal identifier order.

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
- Unknown namespaced keys are preserved as opaque public key entries and must
  not be used for cryptographic operations until trusted implementations and
  policies support them.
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

## 7. Current implementation limits

- Maximum complete file size: 16 MiB + 10-byte header.
- Maximum key entries: 64.
- Maximum public-key byte string: 16 KiB.
- Maximum group recipients: 128.
- Maximum encrypted ciphertext byte string: 16 MiB.
