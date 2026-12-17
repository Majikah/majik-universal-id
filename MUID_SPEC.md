# Majik Universal ID Protocol Specification (MUID)

**Package:** `@majikah/majik-universal-id`  
**Package line:** 2.0.x  
**Current protocol:** MUID V2  
**Legacy protocol:** MUID V1 (read compatibility)  
**Media type:** `application/vnd.majikah.muid`  
**File extension:** `.muid`

This is the single normative specification for MUID protocol V1 and V2. It
defines the binary container, CBOR payloads, key registries, attestations,
identity transcript, encrypted private information, compatibility behavior,
security limits, and V1-to-V2 migration.

The word *protocol* refers to the domain and artifact generation. It must not
be confused with the historical `identity_version`, container version,
payload version, key-set schema version, Majik Signature version, or
MajikEnvelope version.

## 1. Version model

MUID versions several layers independently:

| Version coordinate | V1 compatibility | V2 current | Meaning |
|---|---:|---:|---|
| MUID domain protocol | 1 | 2 | Domain identity and protocol behavior |
| Binary container | 1 | 2 | Header framing version byte |
| CBOR payload | 1 | 2 | Root payload schema |
| Historical `identity_version` | 1 or 2 | 2 in new V2 identities | Legacy domain hash profile; not the protocol number |
| Key-set schema | 1 | 2 | Namespaced public-key registry schema |
| Majik Signature | V1 | V2 | Identity attestation and content-signature record format |
| Private-info envelope | MajikEnvelope V3 historically; MJKMSG V1 for current writes | MJKMSG V1 for new writes; V3 read compatibility | Independently versioned encrypted subdocument |
| Private-info KEM | ML-KEM-768 | ML-KEM-512/768/1024; default 768 | KEM selected independently from Signature V2 algorithms |

### 1.1 V1 and V2 at a glance

| Concern | MUID V1 | MUID V2 |
|---|---|---|
| Lifecycle | Frozen compatibility implementation | Current/default protocol |
| Root SDK creation API | Explicit `/v1` API | Root `MajikUniversalID.create()` |
| Container/payload | Version 1 / version 1 | Version 2 / version 2 |
| Identity claims in artifact | Identity ID; remaining profile claims are carried by the domain compatibility record | ID, user ID, account ID, username, creation timestamp |
| Key registry | Version-1 namespaced registry | Version-2 namespaced registry with signed revision |
| Core key profile | Requires the four established core namespaces | Requires the four established core namespaces; registered key set can include supported additional namespaces |
| Identity attestation | Compact Majik Signature V1 projection; signer keys resolved from registry | Complete Majik Signature V2 record stored as CBOR byte string |
| Attestation commitment | Historical identity hash and V1 signed-field profile | Canonical domain-separated identity transcript |
| Hash selection | Historical V1 identity hash profiles | Registered MajikHash algorithm is recorded in Signature V2 |
| Content/file signatures | Signature V1 semantics | Signature V2 semantics for V2 identities |
| Encrypted private info | MJKMSG V1 (new); MajikEnvelope v3 (legacy read) | MJKMSG V1 (new); MajikEnvelope v3 (legacy read) |
| Private-info KEM | ML-KEM-768 | ML-KEM-512/768/1024 (default 768) |
| Persistence | Legacy JSON and version-1 split bundle | Full compatibility JSON plus authoritative V2 artifact, or version-2 split bundle |
| Migration | Source format | Explicitly migrated using matching unlocked private key |

V2 adds identity ownership and tenant scope to the signed artifact and adopts
Signature V2 for identity attestations. New V2 identities write private-info
as MJKMSG V1. Earlier V2 artifacts containing MajikEnvelope V3 remain readable
and retain their original transcript representation. MUID V1 continues to use
its frozen MajikEnvelope V3 schema.

## 2. Binary container framing

Both generations use the same 10-byte header layout. All multi-byte integers
are unsigned big-endian.

| Offset | Length | Field | V1 value | V2 value |
|---:|---:|---|---|---|
| 0 | 4 | Magic | ASCII `MUID` | ASCII `MUID` |
| 4 | 1 | Container version | `0x01` | `0x02` |
| 5 | 1 | Reserved flags | `0x00` | `0x00` |
| 6 | 4 | Payload length | Unsigned big-endian CBOR byte length | Unsigned big-endian CBOR byte length |
| 10 | Variable | Payload | Exactly one CBOR data item | Exactly one CBOR data item |

The declared payload length MUST be non-zero, no greater than 16 MiB, and
exactly equal to the number of bytes after the header. Trailing bytes are
forbidden. Readers MUST reject incorrect magic, unsupported versions,
non-zero reserved flags, zero or oversized payload declarations, truncation,
mismatched lengths, malformed CBOR, and trailing CBOR data.

The version byte is authoritative. A V1 artifact parser MUST reject a V2
container and a V2 artifact parser MUST reject a V1 container. A parser must
not silently downgrade or infer a format from payload shape.

The IANA media type and extension are shared by both generations:
`application/vnd.majikah.muid` and `.muid`.

## 3. MUID V1 payload

The V1 CBOR root document contains:

| Field | Required | Meaning |
|---|---|---|
| `version` | Yes | Integer `1` |
| `id` | Yes | MUID identity identifier |
| `signing_key` | Yes | Version-1 namespaced public-key registry |
| `signature` | Yes | Compact Majik Signature V1 identity attestation |
| `private_info` | No | Encrypted MajikEnvelope v3 |

The V1 wire keys use the legacy snake_case field names. Cryptographic bytes
are CBOR byte strings, not Base64 text. JSON-facing types use canonical
padded Base64 for byte values.

### 3.1 V1 signing-key registry

`signing_key` contains `version: 1`, a raw 32-byte `fingerprint`,
a positive uint32 `keysVersion`, and an array of `{ id, publicKey }`
entries.

V1 requires the four core namespaces:

| Namespace | Algorithm | Purpose |
|---|---|---|
| `classic:x25519` | X25519 | Majik Key identity fingerprint and envelope recipient binding |
| `classic:ed25519` | Ed25519 | Classical signature component |
| `pq:ml-kem-768` | ML-KEM-768 | Post-quantum envelope key encapsulation |
| `pq:ml-dsa-87` | ML-DSA-87 | Post-quantum signature component |

Every identifier MUST be a registered `KeyId` from
`@majikah/majik-key`. Unknown identifiers and duplicate entries are rejected.
Entries are emitted in ordinal identifier order. The identity fingerprint is
SHA-256 of the raw X25519 public key. The V1 registry is bounded to 64
entries; identifiers are at most 128 characters and each raw public-key
value is at most 16 KiB. The registry includes all four required core entries.

The domain mutation APIs require the currently bound, unlocked `MajikKey`.
Each add, remove, or update increments `keysVersion`, recalculates the
historical identity commitment as applicable, and verifies a replacement
Signature V1 attestation before committing. Core keys cannot be mutated
independently; use key rotation. Removing an optional namespace changes only
the MUID identity's published key set, not the underlying Majik Key account.

### 3.2 V1 signature record

The V1 `signature` field is the compact Signature V1 identity projection.
Signer public keys are resolved from the V1 key registry rather than copied
into the signature record.

Its CBOR-native cryptographic values have fixed sizes: signer fingerprint
32 bytes, content hash 32 bytes, Ed25519 signature 64 bytes, and FIPS 204
ML-DSA-87 signature 4,627 bytes. Optional allowlist, version-chain, and
session-context hashes are 32 bytes each. The advisory content type and
signature timestamp are text. The signer fingerprint MUST equal the registry
fingerprint. Signature V1 semantics remain in force for all historical V1
identity records, even when an application uses Majik Signature 2.x; callers
must use the explicit V1 handler for these records. The serialized identity
signature is bounded to 64 KiB.

### 3.3 V1 encrypted private information

The optional `private_info` value is MajikEnvelope v3 represented with
CBOR-native byte strings. It supports the existing single-recipient and
group-recipient envelope shapes.

The single-recipient payload contains a 12-byte IV, AES-GCM ciphertext
(including its 16-byte authentication tag), and 1,088-byte ML-KEM-768
encapsulation ciphertext. Group payloads contain the same IV and ciphertext,
plus up to 128 recipient entries. Each recipient entry contains a 32-byte
fingerprint, 1,088-byte ML-KEM ciphertext, and 32-byte encrypted AES key.
The encrypted ciphertext is bounded to 16 MiB.

The envelope fingerprint MUST match the MUID registry fingerprint. Group
recipient entries MUST be unique and are serialized in fingerprint order.
Neither an envelope `plaintext` property nor decrypted in-memory profile
data may be encoded. The `private_info` field may be absent for a historical
identity in the pending-reverification state, before private information is
re-encrypted under the active key. The codec does not infer verification
tier; the domain layer validates whether absence is allowed for the identity.

## 4. MUID V2 payload

The V2 CBOR root document contains:

| Field | Required | Meaning |
|---|---|---|
| `version` | Yes | Integer `2` |
| `id` | Yes | Bounded MUID identity identifier |
| `userId` | Yes | MajikUser identifier |
| `accountId` | Yes | Tenant/account scope |
| `username` | Yes | Username string or CBOR null |
| `createdAt` | Yes | Canonical ISO 8601 creation timestamp |
| `signingKey` | Yes | Version-2 namespaced public-key registry |
| `signature` | Yes | Complete Signature V2 record as a CBOR byte string |
| `privateInfo` | No | New MJKMSG V1 wrapper with native bytes; legacy MajikEnvelope v3 accepted |

V2 uses the camelCase field names shown above. Unknown root or nested fields
are rejected. Cryptographic byte values are CBOR byte strings. The embedded
Signature V2 CBOR record is opaque to MUID and is decoded by the
Majik Signature V2 parser so its schema and validation rules remain owned by
that package.

### 4.1 V2 signing-key registry

`signingKey` contains `version: 2`, a raw 32-byte `fingerprint`, a
positive uint32 `keysVersion`, and an array of `{ id, publicKey }` entries.

Every key ID MUST be registered in Majik Key's `KeyId` namespace. Duplicate
identifiers are forbidden; entries are normalized into ordinal identifier
order. The registry contains between 2 and 64 entries, each ID is at most
128 characters, and each raw public key is non-empty and at most 16 KiB.

The registry MUST contain `classic:x25519`. Its public key is exactly 32
bytes, and the fingerprint MUST equal SHA-256 of those raw bytes. The identity
ID, user ID, account ID, and non-null username are each limited to 256
characters. Other
registered public-key entries are not constrained to V1's fixed four-key
profile. A namespace being registered does not itself guarantee that its
algorithm is enabled or usable by the runtime; Majik Key and Majik Signature
enforce algorithm availability and policy.

The Signature V2 record's signer fingerprint MUST match the registry
fingerprint. Every signer key in the signature record MUST exist in the MUID
registry with identical public-key bytes. The registry may also contain
additional keys, including encryption keys not used for attestation.

### 4.2 Majik Signature V2 identity attestation

The V2 `signature` field contains exactly one Signature V2 CBOR record.
It MUST declare both `version: 2` and `payloadVersion: 2`. A migrated
Signature V1 record is not a valid V2 attestation.

The record carries its signer fingerprint, algorithm-specific signer keys
and signatures, timestamp, optional signed metadata, and a content hash
containing a registered MajikHash algorithm identifier and digest. MUID
validates the record through `MajikSignatureRecordV2.fromCBOR()`.

The content hash MUST equal the registered MajikHash digest of the canonical
identity transcript defined in section 5. There is no implicit fallback to
SHA-256 or SHA3. The default newly created identity profile is hybrid
Ed25519 + ML-DSA-87. Callers may select another supported registered signing
profile and hash algorithm through the V2 creation options.

### 4.2 V2 identity core keys and signature profiles

SDK-created MUID V2 identities retain four core key namespaces:
`classic:x25519`, `classic:ed25519`, `pq:ml-kem-768`, and
`pq:ml-dsa-87`. They remain registered regardless of the active signing
profile.

| Profile | Active signing algorithms |
|---|---|
| `hybrid-standard` (default) | Ed25519 + ML-DSA-87 |
| `hybrid-light` | Ed25519 + ML-DSA-44 |
| `pq-hybrid-compact` | ML-DSA-87 + SLH-DSA-SHA2-128S |
| `maximum-pq` | ML-DSA-87 + SLH-DSA-SHAKE-256S |
| `custom` | Caller-supplied `signatureAlgorithms` |

Profiles select registered Majik Key identifiers; they do not derive missing
key material. Creation and re-attestation MUST fail if a selected signer key
is absent. Re-attestation MUST preserve the active signer algorithm list.

### 4.3 V2 private-info representation

New MUID V1 and MUID V2 full JSON represent MJKMSG V1 private information as:

~~~typescript
{
  format: "mjkmsg-v1";
  bytes: string; // canonical padded Base64 of exact native MJKMSG V1 bytes
}
~~~

The wrapper MUST contain exactly these two fields. The byte string MUST parse
as one complete MJKMSG V1 envelope. A recipient MUST match the identity's
registered X25519 fingerprint and public key. Its KEM identifier MUST resolve
to a registered MUID key-set entry, and its KEM public-key fingerprint MUST
equal SHA-256 of that registered public key. Plaintext and private-key data
are forbidden.

The corresponding V2 CBOR `privateInfo` map contains `format:
"mjkmsg-v1"` and `bytes` as a native CBOR byte string. The bytes are the exact
MJKMSG V1 binary representation; the nested envelope is not re-encoded.

The private-info KEM is selected with `privateInfoKemKeyId`: ML-KEM-512,
ML-KEM-768, or ML-KEM-1024. ML-KEM-768 is the default. This selection is
independent of the Signature V2 identity profile.

Historical MUID V1 and V2 private-info values containing MajikEnvelope V3
remain readable and are preserved in their original representation. The
outer MUID container version is independent of the private-info envelope
version; adding MJKMSG V1 does not change the MUID V1 or V2 header/payload
version.

## 5. Canonical V2 identity transcript

The identity attestation commits to account ownership, tenant scope, username,
creation time, key registry, and encrypted private-info state. The transcript
is independent of JSON property order and CBOR map ordering.

Every variable-length byte string is prefixed by an unsigned 32-bit
big-endian byte length. The transcript is the concatenation of:

1. UTF-8 domain separator `majik-universal-id-identity-v2\0`;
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
11. private-info marker: `0x00` if absent, `0x01` for a historical MajikEnvelope V3 value, or `0x02` for a current MJKMSG V1 value.

For marker `0x01`, append the historical V3 uint32 envelope version,
length-prefixed raw envelope fingerprint, length-prefixed IV and ciphertext,
and payload discriminator `0x01` for single-recipient or `0x02` for
group-recipient. The single-recipient branch appends the length-prefixed
ML-KEM ciphertext. The group branch appends uint32 recipient count followed
by recipients sorted by raw fingerprint bytes; each contributes length-
prefixed fingerprint, ML-KEM ciphertext, and encrypted AES key.

For marker `0x02`, append the uint32 length-prefixed exact native MJKMSG V1
binary envelope bytes. Do not parse and re-encode those bytes while building
the MUID identity transcript.

The Majik Signature V2 content hash is computed over these transcript bytes
using the algorithm declared by the signature record. A content-hash mismatch
is an integrity error and MUST be rejected before signature verification.

## 6. Encrypted private information

MUID V1 artifacts historically carried MajikEnvelope V3 private-info and
continue to read it unchanged. Current identities use MJKMSG V1 in both
MUID container generations. MJKMSG V1 supports
ML-KEM-512, ML-KEM-768, or ML-KEM-1024 and uses X25519 key agreement,
HKDF-SHA-256, and AES-256-GCM as defined by the MJKMSG V1 specification.
ML-KEM-768 is the default.

For MJKMSG V1, the MUID V2 key registry MUST contain the selected KEM public
key, the identity's X25519 public key, and the four core identity keys. The
MJKMSG recipient fingerprint and identity public key MUST match the MUID
key-set fingerprint and X25519 entry. The recipient's KEM public-key
fingerprint MUST match SHA-256 of the registered KEM public key. The
recipient key-agreement public key MUST match the registered X25519 key.

Historical MUID V1 and V2 artifacts that contain a MajikEnvelope V3
private-info value remain readable. The V2 identity transcript is reconstructed
using the original V3 marker and field encoding; old envelopes are not silently
rewritten to MJKMSG V1. A MJKMSG V1 wrapper is encoded as a tagged private-info
map with exact native bytes in CBOR for either outer container generation.

Decrypted profile data is memory-only and is never included in a persisted
JSON projection, compact projection, or binary artifact.

## 7. JSON and split-persistence representations

### 7.1 V1 compact projection and split bundle

The V1 split-persistence bundle has the logical shape:

~~~typescript
interface MajikUniversalIDBundle {
  version: 1;
  compact: MajikUniversalIDCompactJSON;
  muid: Blob | Uint8Array | ArrayBuffer;
}
~~~

The compact record has `compact_version: 1` and retains the historical
`identity_version: 1 | 2`. It contains identity and account coordinates,
the public X25519 key, user reference, public profile and Didit metadata,
settings, timestamps, integrity hash, and the non-cryptographic key metadata
`kdf_version` and `registered_at`. It deliberately omits the complete
signing-key bundle, full identity signature, and encrypted private envelope.
Its private-info field is exactly `{ encrypted: true }`.

The companion version-1 `.muid` artifact carries the namespaced key set,
compact hybrid signature, and encrypted MajikEnvelope v3. The compact row
alone is not a complete identity and must not be passed to `fromJSON()`.
Reconstruct through `fromBundle()`.

V1 bundle reconstruction validates the plain-object bundle and compact schema,
parses the artifact, cross-checks the identity ID and key-set fingerprint,
checks that the signature signer matches the fingerprint, compares the core
public keys and signing-key metadata, and validates private-envelope state.
It then verifies the historical identity hash and hybrid identity attestation
before returning the domain identity. The legacy parser normalizes historical
timestamp representations before signature verification. A supplied key may
be used for an in-memory private-info decryption attempt; decryption failure
does not change the persisted representation.

### 7.2 V2 full JSON


The V2 full-JSON compatibility form retains the profile and verification
metadata needed by existing integrations. It contains `protocol_version: 2`,
`compatibility_signature_v1` (a Signature V1 bridge used only to rebuild
the retained V1 compatibility domain state), and `muid_v2` (the complete
authoritative V2 artifact encoded as canonical Base64).

The full JSON form does not duplicate the full V2 public-key registry or
encrypted private envelope. The V2 artifact is authoritative for those values
and for the Signature V2 identity attestation. The loader validates the
compatibility projection against the artifact before returning a domain
identity.

### 7.3 Compact projection and bundle

The V2 bundle has the logical shape:

~~~typescript
interface MajikUniversalIDV2Bundle {
  version: 2;
  compact: MajikUniversalIDV2CompactJSON;
  muid: Uint8Array | ArrayBuffer | Blob;
}
~~~

The V2 compact projection extends the legacy compact row: it retains
`compact_version: 1` and the historical `identity_version`, and adds
`protocol_version: 2` plus `compatibility_signature_v1`. This is intentional:
`compact_version` describes the compact-row schema, `identity_version`
describes the historical identity hash profile, `protocol_version` selects
MUID V2 behavior, and the outer bundle `version: 2` identifies the V2 bundle
shape. These values are not interchangeable.

The compact projection contains queryable identity coordinates and profile,
verification, settings, hash, and minimal key metadata. It deliberately omits
the complete namespaced public-key registry and encrypted private envelope.
Its private-info metadata is represented only as `{ encrypted: true }`.
The companion `.muid` artifact contains the authoritative cryptographic
material.

Use `toBundle()` and `fromBundle()` for split persistence. Do not pass the
compact projection alone to `fromJSON()`. Reconstruction cross-checks
identity ID, user ID, account ID, username, creation timestamp, key metadata,
signer fingerprint, signature keys, and private-envelope state before
returning the identity.

The version-1 bundle remains supported through the version-aware root domain
facade and the explicit V1 entry point.

## 8. Parsing, verification, and trust

The complete artifact parser checks container framing, bounded input, CBOR
structure, schema fields, byte lengths, namespace registration, key
relationships, transcript binding, and cross-field consistency. The lightweight
`isMUID()` and `getVersion()` helpers only inspect the magic prefix and header
version; they do not validate the complete container. Structural parsing and
cryptographic verification are distinct operations.

- `MajikUniversalIDMUID.from()` parses the current V2 artifact.
- `MajikUniversalIDMUIDV1.from()` parses a legacy V1 artifact.
- The V1 and V2 `from()` methods perform full structural decoding; their
  `isMUID()` and `getVersion()` helpers are lightweight header inspection.
- `verifyIdentityAttestation()` verifies the V2 Signature V2 record against
  the signer public keys embedded in that artifact.
- `MajikUniversalID.fromJSON()` and `fromBundle()` reconstruct a domain
  identity and cross-check the artifact against the compatibility projection.

A self-contained artifact cannot establish an independent trust anchor.
Applications MUST compare the signer fingerprint and relevant public keys
with an independently trusted account, identity provider, or authenticated
key registry before treating the identity as externally trusted. Server-side
authorization, tenant policy, revocation, and persistence concurrency remain
application responsibilities.

## 9. Encoding, input bounds, and security requirements

Both payload generations use CBOR maps and native byte strings. V1 normalizes
key-entry ordering, but the codec does not claim to emit RFC 8949 deterministic
CBOR. V2 identity signing does not depend on map ordering: it hashes the
separately specified canonical transcript. Readers consume exactly one root
CBOR item and reject trailing data.

The current implementation applies the following principal bounds:

| Input or field | Limit |
|---|---:|
| V1/V2 CBOR payload | 16 MiB |
| Complete artifact | 16 MiB + 10-byte header |
| JSON deserialization input | 24 MiB |
| JSON graph depth | 32 |
| JSON graph nodes | 100,000 |
| CBOR nesting depth | 32 |
| CBOR items | 100,000 |
| V1/V2 key registry entries | 64 |
| Key identifier length | 128 characters |
| Raw public-key entry | 16 KiB |
| V2 Signature CBOR record | 2 MiB |
| V2 identity/ownership text fields (ID, user ID, account ID, username) | 256 characters |
| V1 group recipients | 128 |
| V1 encrypted ciphertext | 16 MiB |

Implementations MUST reject oversized input before reading or decoding the
full value where the input API exposes its size. JSON validation must not
invoke accessor properties or accept cycles, sparse arrays, unsupported
prototypes, unexpected symbol fields, excessive nesting, or excessive item
counts. Base64 values must be canonical and size-bounded before decoding.
CBOR parsing must enforce depth/item bounds, validate UTF-8, consume exactly
one top-level data item, and reject trailing bytes.

Private signing keys, KEM secret keys, decrypted personal information, and
plain-text private envelopes MUST NOT be serialized into a MUID artifact.
Persisted artifacts should be stored in private, access-controlled storage.

## 10. V1 compatibility and V1-to-V2 migration

The package root is V2-first, but remains version-aware when loading
historical records:

- New root-level identities use protocol V2.
- Historical V1 JSON and version-1 bundles load with their original V1
  verification semantics by default.
- Loading a V1 identity does not silently change its protocol or re-sign it.
- The explicit `/v1` and `/protocol/v1` entry points remain available for
  legacy integrations.

Migration is opt-in. Use `migrateToV2: true` with `fromJSON()` or
`fromBundle()`, or call `migrateToV2(key)` on an already loaded V1 facade.
The supplied `MajikKey` MUST be unlocked and its fingerprint MUST match the
existing identity signer.

For a historical identity hash profile 1, migration first derives the current
namespaced key-set commitment and upgrades/re-signs the compatibility identity
projection using the explicit Signature V1 handler. It then creates a
separate Signature V2 attestation over the V2 canonical identity transcript.
Both results are verified before the facade replaces its state. An identity
already represented by V2 is left unchanged. If a key is locked, mismatched,
or a validation step fails, migration rejects and does not partially replace
the facade's state.

A historical public-only artifact can be parsed and verified as V1, but it
cannot be re-signed into V2 without the matching unlocked private key. Source
JSON, bundles, and binary artifacts are not modified by the migration API.

## 11. SDK entry points

| Import | Meaning |
|---|---|
| `@majikah/majik-universal-id` | Stable root orchestrator; unsuffixed creation defaults to V2 and loading dispatches V1/V2 without implicit migration |
| `@majikah/majik-universal-id/v2` | Explicit V2 exports |
| `@majikah/majik-universal-id/protocol/v2` | Explicit V2 protocol exports |
| `@majikah/majik-universal-id/v1` | Explicit V1 compatibility exports |
| `@majikah/majik-universal-id/protocol/v1` | Explicit V1 protocol exports |

The root `MajikUniversalID` is a stable orchestrator with explicit
`MajikUniversalID.v1` and `MajikUniversalID.v2` handlers. Unsuffixed creation
uses V2; deserialization delegates to the version-aware V2 facade, which
preserves historical V1 records unless migration is explicitly requested.
The root `MajikUniversalIDMUID` name refers to the current V2 artifact parser.
Root aliases `MajikUniversalIDV1`, `MajikUniversalIDV2`,
`MajikUniversalIDMUIDV1`, and `MajikUniversalIDMUIDV2` remain available.
Versioned entry points export the concrete protocol classes without changing
their wire semantics.


## 12. Public key-generation ledger (application-level)

The key-generation ledger is an application persistence contract; it is not
embedded in the MUID binary artifact. Each generation record retains its
fingerprint, lifecycle status, activation/deactivation window, and the
commitment used by the applicable identity implementation.

New MUID V2 generation records SHOULD also persist
`signing_key_set` with this JSON shape:

```ts
{
  version: 2,
  fingerprint: string,
  keysVersion: number,
  keys: Array<{ id: KeyId; publicKey: string }>
}
```

The registry MUST be copied from a successfully reconstructed MUID V2
artifact whose identity attestation has been verified. The generation
fingerprint MUST equal the registry fingerprint. The key entries MUST be the
complete algorithm-indexed public registry from that generation, not merely
the algorithms selected by one signature. Private keys, encrypted private
information, and decrypted profile data MUST NOT be placed in the ledger.

Historical records created before this field existed remain readable, but an
algorithm-agile verifier MUST NOT treat keys supplied only by a signature
envelope as trusted historical identity keys. It may use a legacy
bundle-hash check only for the exact legacy profile that the stored commitment
covers. An unsupported historical profile MUST remain explicitly
unsupported rather than being silently accepted or downgraded.

The current generation's public registry is exposed through
`MajikIDPublicView.signing_key_set`. V1 records may expose a version-1
registry; V2 records expose the exact version-2 registry. The older fixed
`signing_key` property remains for V1 compatibility.
