# Majik Universal ID

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-universal-id) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-universal-id) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-universal-id)](https://badge.socket.dev/npm/package/@majikah/majik-universal-id) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MUID](https://img.shields.io/badge/IANA-vnd.majikah.muid-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.muid) [![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig)

**Majik Universal ID (MUID) 2.0** defaults to the independently versioned MUID protocol V2. New identities use an algorithm-agile Majik Signature V2 attestation bound to the identity owner, tenant scope, username, creation time, namespaced public-key registry, and encrypted private information.

The package retains an explicit V1 compatibility API for historical identities, Signature V1 records, and the original binary container. The root API now creates and verifies V2 identities by default; loading a historical V1 record does not silently migrate or re-sign it.

> **Target release:** 2.0.0 (pre-release review)  
> **Package:** `@majikah/majik-universal-id`  
> **License:** Apache-2.0

---
## Table of Contents
- [Majik Universal ID](#majik-universal-id)
  - [Table of Contents](#table-of-contents)
  - [What it provides](#what-it-provides)
  - [Architecture at a glance](#architecture-at-a-glance)
  - [Protocol version layout](#protocol-version-layout)
    - [Signature protocol compatibility](#signature-protocol-compatibility)
  - [Installation](#installation)
  - [Core concepts](#core-concepts)
    - [Identity versions](#identity-versions)
    - [Key binding and fingerprint](#key-binding-and-fingerprint)
    - [Inspecting and managing namespaced public keys](#inspecting-and-managing-namespaced-public-keys)
    - [Private information](#private-information)
  - [Quick start](#quick-start)
  - [Recommended persistence: compact row + private artifact](#recommended-persistence-compact-row--private-artifact)
    - [1. Create the bundle](#1-create-the-bundle)
    - [2. Reconstruct and verify](#2-reconstruct-and-verify)
  - [Full JSON and Base64 compatibility](#full-json-and-base64-compatibility)
  - [Migrating legacy identities to V2](#migrating-legacy-identities-to-v2)
  - [Working with private information](#working-with-private-information)
  - [Signing and verification](#signing-and-verification)
    - [Sign content](#sign-content)
    - [Verify content](#verify-content)
    - [Sign and verify files](#sign-and-verify-files)
  - [Key rotation](#key-rotation)
  - [Verification state and mutability](#verification-state-and-mutability)
  - [The `.muid` binary format](#the-muid-binary-format)
    - [Low-level artifact API](#low-level-artifact-api)
  - [Validation and security boundaries](#validation-and-security-boundaries)
  - [API reference](#api-reference)
  - [Compatibility and versioning](#compatibility-and-versioning)
  - [Related documentation](#related-documentation)
  - [Related packages](#related-packages)
  - [Contributing](#contributing)
  - [License](#license)
  - [Author](#author)
  - [Contact](#contact)


---

## What it provides

- **Cryptographic identity binding.** A MajikUniversalID binds a MajikUser account to a MajikKey public-key identity and account scope.
- **Algorithm-agile identity attestation.** Protocol V2 uses Majik Signature V2 and MajikHash; the default signing profile is hybrid Ed25519 + ML-DSA-87, with the profile and hash explicitly recorded.
- **Versioned public-key sets.** A namespaced key set records the classic and post-quantum public keys associated with the identity.
- **Encrypted private information.** New MUID V2 identities write MJKMSG V1 envelopes using ML-KEM-768 by default, with ML-KEM-512/768/1024 selectable. Historical MajikEnvelope V3 envelopes remain readable in both MUID container generations. Decrypted values are memory-only and excluded from persisted representations.
- **Compact persistence.** Store a small queryable JSON projection in the database and the accompanying `.muid` artifact in private object storage.
- **Portable binary format.** A fixed header and CBOR payload encode cryptographic values as byte strings instead of Base64 text.
- **Compatibility.** V1 identities and Signature V1 records remain loadable through the version-aware facade and the explicit `/v1` API.
- **Key-generation history.** Rotation APIs support normal MajikKey signers and native/secure-keystore signer callbacks.

## Architecture at a glance

MUID exposes a stable root orchestrator and two version-owned protocol implementations:

| Layer | Purpose | Main API |
|---|---|---|
| Root orchestrator | Version-aware identity factories, loading, and protocol-handler selection | `MajikUniversalID` |
| Domain identity | Identity lifecycle, integrity, attestation, private information, signing and verification | `MajikUniversalID.v1`, `MajikUniversalID.v2` |
| Binary artifact | Framing, CBOR encoding and structural parsing | `MajikUniversalIDMUID` |
| Compact persistence | Queryable database projection | `toCompact()` |
| Split persistence | Compact projection plus companion artifact | `toBundle()`, `fromBundle()` |

The `.muid` parser validates the container and its schema. **Parsing a valid artifact is not, by itself, an identity trust decision.** Reconstruct a domain identity with `MajikUniversalID.fromBundle()` to cross-check the compact record, validate the canonical identity transcript, and verify the V2 identity attestation against the artifact's signer keys. Applications must still bind those keys to an independently trusted account.

## Protocol version layout

The implementation is organized by protocol generation:

- `src/protocol/v1` contains the frozen 1.x compatibility implementation:
  historical identity v1/v2 hash profiles, Signature V1 attestations, and
  MUID container/payload V1.
- `src/protocol/v2` contains the current domain facade, canonical identity
  transcript, version-2 key registry, Majik Signature V2 attestation adapter,
  and MUID container/payload V2.
- The package root exports a stable `MajikUniversalID` orchestrator, following the versioned-handler pattern used by Majik Signature. Unsuffixed creation uses V2; `MajikUniversalID.v1` and `MajikUniversalID.v2` expose the concrete domain handlers.
  The explicit `@majikah/majik-universal-id/v1`, `/v2`, and protocol entry points expose the corresponding implementations.
- Historical integrations can import `MajikUniversalIDV1` and
  `MajikUniversalIDMUIDV1` from the root, or use
  `@majikah/majik-universal-id/v1`.
- The normative V1 and V2 framing, payload schemas, key registries, attestations,
  transcript construction, limits and migration rules are consolidated in
  [MUID_SPEC.md](./MUID_SPEC.md).
- `src/core` contains shared domain, schema, validation, Didit, and utility
  code that is not owned by a single wire protocol. Protocol wire types and
  codecs live only under their versioned `src/protocol/v1` or
  `src/protocol/v2` directory.

The root orchestrator delegates new creation to V2 and delegates deserialization to the version-aware V2 facade. Historical V1 JSON and version-1 bundles remain on their original verification path unless callers explicitly request migration with the matching unlocked key. Direct legacy workflows remain available through `MajikUniversalID.v1`.

### Signature protocol compatibility

MUID protocol V1 uses the explicit Majik Signature V1 handler for its persisted
identity v1/v2 records, content signatures, file operations, rotation
certificates, and historical verification. This remains true while depending
on Majik Signature 2.x: the dependency's unsuffixed signing API defaults to
Signature V2, so V1 callers must opt into `MajikSignature.v1`.

The MUID protocol version, historical `identity_version`, MUID container
version, CBOR payload version, and Majik Signature protocol version are
independent. Do not silently migrate or re-serialize an existing identity v1/v2
record as a Signature V2 record.

## Installation

```bash
npm install @majikah/majik-universal-id
```

The package declares its Majik Key, Majik Signature, Majik Envelope, Majik User, hashing, and CBOR dependencies. They are installed through the package dependency graph.

The current dependency set requires **Node.js 24.0.0 or later**. The library is published as an ESM TypeScript package with generated declaration files. Browser and edge deployments should validate the complete dependency stack in their target runtime, including Web Crypto and binary APIs.

## Core concepts

### Identity versions

MUID keeps several version coordinates independent:

- Historical `identity_version: 1` and `identity_version: 2` identify the original V1 domain hash profiles. They remain part of the compatibility projection and are not the new protocol version.
- `protocol_version: 2` identifies the current domain/wire protocol. Its V2 attestation signs a canonical transcript containing the identity ID, user and account ownership, username, creation timestamp, key registry, and encrypted private envelope.
- The outer container version and CBOR payload version independently select the binary framing and payload schema. V2 uses container/payload version 2; V1 artifacts remain version 1.
- The Majik Signature and MJKMSG record versions are independently encoded. V2 identity attestations use Signature V2; new private-info envelopes use MJKMSG V1 (ML-KEM-768 by default). Existing V2 artifacts with MajikEnvelope V3 private info remain readable.

Legacy hashes and Signature V1 attestations are verified through the original V1 path. Loading or exporting a legacy record does not silently rewrite its hash or signature.

### Key binding and fingerprint

The default Majik Key account profile includes these core keys:

| Identifier | Algorithm | Purpose |
|---|---|---|
| `classic:x25519` | X25519 | Key agreement / envelope recipient identity |
| `classic:ed25519` | Ed25519 | Classical signature component |
| `pq:ml-kem-768` | ML-KEM-768 | Post-quantum key encapsulation |
| `pq:ml-dsa-87` | ML-DSA-87 | Post-quantum signature component |

The Majik Key fingerprint is the Base64-encoded SHA-256 digest of the raw X25519 public key. V2 binds the registered public-key set to that fingerprint and the identity owner. The fixed legacy `signing_key` projection remains available for compatibility.

### Inspecting and managing namespaced public keys

Use `KeyId` from `@majikah/majik-key` for namespace values. Identity and
artifact inspection return detached raw public-key bytes, matching Majik Key's
`getPublicKey()` convention:

```typescript
import { KeyId } from "@majikah/majik-key";
import { MajikUniversalIDMUID } from "@majikah/majik-universal-id";

const publicKeys = identity.getPublicKeys();
const x25519 = identity.getPublicKey(KeyId.X25519);

// Structural artifact inspection; this does not verify identity trust.
const artifactKeys = await MajikUniversalIDMUID.getPublicKeys(muidBytes);
const mlKem = await MajikUniversalIDMUID.getPublicKey(
  muidBytes,
  KeyId.ML_KEM_768,
);
```

To change the identity's public-key set, pass the namespace and its currently
bound, **unlocked** `MajikKey`. Omit the final argument to copy the namespace's
public key from that MajikKey, or provide replacement raw `Uint8Array` bytes
from another key source:

```typescript
await identity.addPublicKey(KeyId.ML_KEM_512, key, newPublicKeyBytes);
await identity.updatePublicKey(KeyId.ML_KEM_512, key, renewedPublicKeyBytes);
await identity.removePublicKey(KeyId.ML_KEM_512, key);
```

Every mutation advances `keysVersion`, signs the updated identity commitment
with the current bound key, and verifies the hybrid attestation before
committing state. Mutations require a mutable identity. The four core keys
cannot be added, changed or removed independently; replace them through
`rotateKey()`. Removing an optional key affects only the MUID identity's
published key set, not the key material stored in the Majik Key account.



### Signature profiles

New MUID V2 identities accept a named Signature V2 profile through
`signatureProfile`. The default is `"hybrid-standard"`.

| Profile | Signature algorithms |
|---|---|
| `hybrid-standard` | Ed25519 + ML-DSA-87 |
| `hybrid-light` | Ed25519 + ML-DSA-44 |
| `pq-hybrid-compact` | ML-DSA-87 + SLH-DSA-SHA2-128S |
| `maximum-pq` | ML-DSA-87 + SLH-DSA-SHAKE-256S |
| `custom` | Explicit `signatureAlgorithms` array required |

The four identity core keys (X25519, Ed25519, ML-KEM-768 and ML-DSA-87)
remain in the MUID key registry regardless of the selected signature profile.
The SDK fails when a selected signing key is missing rather than silently
substituting another profile. Re-attestation preserves the active algorithms.

New identity creation also accepts `privateInfoKemKeyId` to select ML-KEM-512,
ML-KEM-768 or ML-KEM-1024 for the MJKMSG V1 private-info envelope. Omitting it
uses ML-KEM-768. This choice is independent of the Signature V2 profile.

### Private information

Private personal information is encrypted before persistence. The stored MUID V2 representation contains a versioned private-info wrapper whose `bytes` field is the canonical MJKMSG V1 binary envelope encoded as Base64. The MUID V2 CBOR payload stores those exact bytes as a CBOR byte string. Historical MajikEnvelope V3 values remain accepted. A successful decryption populates an in-memory value for the current instance only.

- Do not store `PrivatePersonalInfo` or a `rehydrated` value.
- Do not put private information into a compact database projection.
- Store the complete encrypted envelope in the companion `.muid` artifact.
- Decrypt only with the intended Majik Key and only in a trusted client or service boundary that is authorized to handle the data.

## Quick start

The SDK expects an existing, validated `MajikUser` and an unlocked `MajikKey`. Obtain those from your account and key-management flows.

```typescript
import { MajikUniversalID } from "@majikah/majik-universal-id";
import type { MajikUser } from "@thezelijah/majik-user";
import type { MajikKey } from "@majikah/majik-key";

// Obtain these from your authenticated account and key-management flows.
declare const user: MajikUser;
declare const key: MajikKey; // must be unlocked

const identity = await MajikUniversalID.create(user, key, {
  account_id: "acct_your_tenant_id",
});

console.log(identity.id);
console.log(identity.protocolVersion); // 2 for newly created identities
console.log(identity.identityVersion); // legacy identity hash profile, not the protocol version
console.log(identity.tier);
console.log(identity.signingKey.fingerprint);
```

Newly created identities use MUID protocol V2 and a Signature V2 attestation. Use `MajikUniversalID.fromJSON()` or `fromBundle()` for untrusted serialized identities; these entry points validate the V2 artifact and its relationship to the compatibility projection.

## Recommended persistence: compact row + private artifact

For new integrations, use the split-persistence bundle instead of storing the full compatibility JSON in the database.

### 1. Create the bundle

```typescript
const bundle = identity.toBundle();

// Persist bundle.compact in your database.
// Persist bundle.muid as a private binary object in object storage.
```

The bundle has this shape:

```typescript
interface MajikUniversalIDV2Bundle {
  version: 2;
  compact: MajikUniversalIDV2CompactJSON;
  muid: Uint8Array;
}
```

The V2 compact projection contains identity coordinates, profile and verification metadata, settings, hash, and minimal key metadata. It deliberately omits the namespaced key set and encrypted private-info envelope. A small `compatibility_signature_v1` projection is retained only to reconstruct the existing profile/Didit domain state; the V2 artifact's Signature V2 attestation is authoritative.

### 2. Reconstruct and verify

```typescript
const restored = await MajikUniversalID.fromBundle({
  version: 2,
  compact: databaseRecord,
  muid: artifactBytes,
});

// fromBundle validates the pairing, canonical V2 transcript and Signature V2 attestation.
const validation = restored.validate();
if (!validation.is_valid) {
  throw new Error("Identity validation failed");
}
```

`fromBundle()` is the intended reconstruction path for compact records. It cross-checks identity identifiers, public keys, signer fingerprint, private-envelope state, and signature projections before returning the domain object.

**Important:** Never pass `bundle.compact` directly to `fromJSON()`. The compact projection is intentionally incomplete.

## Full JSON and Base64 compatibility

The full compatibility serialization remains available for legacy records and integrations that explicitly require a complete JSON value.

```typescript
const fullJSON = identity.toJSON();
const restoredFromJSON = await MajikUniversalID.fromJSON(fullJSON);

const encoded = identity.toBase64();
const restoredFromBase64 = await MajikUniversalID.fromBase64(encoded);
```

For V2 full JSON, `muid_v2` is the authoritative Base64 artifact; `compatibility_signature_v1` and the profile fields are retained for existing integrations. The encrypted envelope and full key set are not duplicated in JSON. The loader verifies the V2 artifact before rebuilding the internal compatibility model. Historical V1 full JSON remains accepted without migration.

## Migrating legacy identities to V2

The root API can load historical V1 JSON records and version-1 split bundles.
Loading preserves the original V1 protocol and signatures by default; it does
not silently upgrade or re-sign the identity.

Migration is explicit and requires the matching, unlocked MajikKey:

~~~typescript
const migrated = await MajikUniversalID.fromBundle(legacyBundle, {
  key: boundUnlockedKey,
  migrateToV2: true,
});

// The same option is supported by fromJSON().
const migratedFromJSON = await MajikUniversalID.fromJSON(legacyJSON, {
  key: boundUnlockedKey,
  migrateToV2: true,
});

// An already-loaded V1 facade can be migrated in place.
await legacyIdentity.migrateToV2(boundUnlockedKey);
~~~

Migration verifies that the supplied key matches the identity's existing
signer. When the historical identity uses hash profile 1, the compatibility
projection is upgraded and re-signed using Signature V1 semantics; a separate
Signature V2 attestation is then created over the canonical V2 identity
transcript. The facade changes to V2 only after both signatures verify.
Migration is idempotent for an identity already represented by V2.

A public-only artifact is not sufficient to migrate: the original matching
private key is required to produce new signatures. Failed migration leaves
the facade's existing protocol state unchanged, and the source JSON or bundle
is not modified.

## Working with private information

```typescript
const result = await identity.decryptPrivate(key);

if (result.success) {
  // Available only in memory for this instance.
  const privateInfo = identity.privateInfo;
  console.log(privateInfo.legal_first_name);
}
```

`decryptPrivate()` returns a result object. Check `success` before accessing the `privateInfo` getter. The getter throws while private information is locked.

To share private information, use `sharePrivate()` with the bound unlocked sender key and the recipients' public Majik Keys. The returned value is an MJKMSG V1 scanner string; distribute it only through an authorized channel.

## Signing and verification

### Sign content

```typescript
const signature = await identity.signContent(
  "The content to authenticate",
  key,
);
```

### Verify content

```typescript
const result = identity.verifyContent(
  "The content to authenticate",
  signature,
);

if (!result.valid) {
  throw new Error(result.reason ?? "Signature is invalid");
}
```

### Sign and verify files

```typescript
const { blob, signature: fileSignature } = await identity.signFile(file, key);
const fileResult = await identity.verifyFile(blob);
```

The signing key must be unlocked and match the identity's bound fingerprint. Signing and mutation operations require a mutable identity. Verification uses public keys and can optionally receive the identity's key-generation history to evaluate signatures made before a rotation.

## Key rotation

The SDK supports two rotation paths:

- `rotateKey(newKey, options)` for applications that can provide the outgoing and replacement MajikKey instances.
- `rotateKeyWithSigner(user, newPublicBundle, options)` for native signers or secure keystores that keep private-key material outside the JavaScript runtime.

The signer-callback path accepts public key material and a signing callback. It verifies the outgoing rotation certificate (when provided) and the replacement identity attestation before returning the new generation record.

The library prepares and validates the cryptographic rotation evidence. **The server remains responsible for authorization policy, cooldowns, generation caps, persistence, and concurrency control.** A successful client-side rotation operation is not a substitute for server-side enforcement.

For historical signature verification, pass the authoritative key-generation ledger to `verifyContent()` or `verifyFile()`.

## Verification state and mutability

The identity derives its tier from its verification metadata. Once the identity reaches a verified tier, mutation and signing methods are restricted. The verification revocation lock also prevents an immediate return to the mutable state.

Use `validate()` to inspect structural and cryptographic consistency locally. Account authorization, user restrictions, policy decisions, and authoritative verification state must still be enforced by the application backend.

## The `.muid` binary format

The binary container is independent of the domain model. The root `MajikUniversalIDMUID` parser refers to the current V2 artifact API; use `MajikUniversalIDMUIDV1` for explicit legacy parsing.

| Header field | Size | Description |
|---|---:|---|
| Magic | 4 bytes | ASCII `MUID` |
| Container version | 1 byte | `0x01` for V1; `0x02` for V2 |
| Reserved flags | 1 byte | Must be `0x00` |
| Payload length | 4 bytes | Unsigned big-endian CBOR byte length |
| Payload | Variable | Exactly one CBOR data item |

V1 payloads contain the legacy compact hybrid identity signature and retain their historical MajikEnvelope V3 private-info schema. V2 payloads contain a complete Majik Signature V2 record as its own CBOR byte string; new V2 private-info is MJKMSG V1 native bytes carried in a CBOR byte string. Pre-existing V2 MajikEnvelope V3 envelopes remain readable. Cryptographic values are CBOR byte strings. The registered media type is `application/vnd.majikah.muid`; the file extension is `.muid`.

The parser rejects unsupported framing, malformed CBOR, trailing data, invalid UTF-8, excessive nesting, and oversized input. See the consolidated [MUID_SPEC.md](./MUID_SPEC.md) for both protocol generations.

### Low-level artifact API

```typescript
import {
  MajikUniversalIDMUID,
  MajikUniversalIDMUIDV1,
  MajikUniversalID,
} from "@majikah/majik-universal-id";

// V2 parser; for V1 use MajikUniversalIDMUIDV1.
const artifact = await MajikUniversalIDMUID.from(artifactBytes);
const document = artifact.toJSON();
const bytes = artifact.toBytes();

// Version-aware public-key extraction supports V1 and V2.
const publicKeys = await MajikUniversalID.getPublicKeys(artifactBytes);
```

`MajikUniversalIDMUID.from()` performs V2 structural and transcript validation only. Use `MajikUniversalID.fromBundle()` to verify the identity attestation and reconstruct the domain identity before relying on it.

## Validation and security boundaries

- Treat database compact rows and binary objects as untrusted input.
- Reconstruct compact records through `MajikUniversalID.fromBundle()`.
- Preserve the compact row and companion artifact as one logical persistence record. Do not mix artifacts from different identities or revisions.
- Store `.muid` artifacts in private, access-controlled object storage.
- Apply account authorization and tenant ownership checks before returning identity data.
- Enforce key-rotation policy, generation history, and concurrency on the server.
- Never persist decrypted private information or private key material.
- Keep cryptographic libraries and the SDK updated, and validate deployments in the actual runtime environment.

The SDK's parsers enforce structural and size limits. Those checks do not replace server authorization, secure storage, operational monitoring, or an independent cryptographic/security assessment.

## API reference

The exported TypeScript declarations and source JSDoc are authoritative for exact method signatures and detailed types. See [API_REFERENCE.md](./API_REFERENCE.md) for package entry points, API groupings, and migration behavior. The main public APIs are:

| API | Purpose |
|---|---|
| `MajikUniversalID.create()` | Create a new identity from a MajikUser and unlocked MajikKey |
| `MajikUniversalID.fromJSON()` / `fromBase64()` | Reconstruct full compatibility records |
| `MajikUniversalID.toCompact()` | Export the database-safe projection |
| `MajikUniversalID.toMUID()` / `toMUIDBytes()` | Export the binary artifact |
| `MajikUniversalID.toBundle()` / `fromBundle()` | Export and reconstruct split persistence |
| `MajikUniversalID.decryptPrivate()` | Decrypt private information in memory |
| `MajikUniversalID.signContent()` / `verifyContent()` | Sign and verify content |
| `MajikUniversalID.signFile()` / `verifyFile()` | Sign and verify files |
| `MajikUniversalID.rotateKey()` | Rotate using MajikKey instances |
| `MajikUniversalID.rotateKeyWithSigner()` | Rotate through a native signer callback |
| `MajikUniversalID.validate()` | Validate local identity consistency |
| `MajikUniversalID.getPublicKeys()` / `getPublicKey()` | Inspect identity public keys by Majik Key namespace |
| `MajikUniversalID.addPublicKey()` / `updatePublicKey()` / `removePublicKey()` | Mutate the signed public-key set with the unlocked bound key |
| `MajikUniversalIDMUID.getPublicKeys()` / `getPublicKey()` | Extract public keys from a structurally parsed .muid artifact |
| `MajikUniversalIDMUID.from()` | Parse a .muid artifact structurally |

## Compatibility and versioning

- Package version: **2.0.0** (pre-release review); root creation/signing API defaults to MUID protocol V2.
- Current binary container/payload version: **2**; the version-aware domain facade can reconstruct V1 records and bundles using the original V1 verification path.
- Current identity attestation: **Majik Signature V2** with the hash algorithm recorded in the signature.
- Current private-info envelope: **MJKMSG V1**, with ML-KEM-768 as the default and ML-KEM-512/768/1024 selectable.
- Historical `identity_version: 1|2`, Signature V1 records, and V1 bundles remain supported.
- Use `MajikUniversalIDV1`, `MajikUniversalIDMUIDV1`, or the `/v1` package entry point for explicit legacy workflows.

Container, payload, historical identity hash, protocol, signature, key-set, and envelope versions are separate compatibility coordinates. See the version matrix in [MUID_SPEC.md](./MUID_SPEC.md).

## Related documentation

- [Unified protocol specification](./MUID_SPEC.md)
- [API reference](./API_REFERENCE.md)
- [Changelog](./CHANGELOG.md)
- [Release procedure](./RELEASE.md)

## Related packages

- [Majik Key](https://github.com/Majikah/majik-key) — key creation, key management and public-key bundles.
- [Majik Signature](https://github.com/Majikah/majik-signature) — hybrid content signatures and verification.
- [Majik Envelope](https://github.com/Majikah/majik-envelope) — encrypted message and private-information envelopes.
- [Majik User](https://github.com/jedlsf/majik-user) — account/user model.

## Contributing

Issues and pull requests are welcome. For protocol changes, update the relevant tests, source JSDoc, `API_REFERENCE.md`, and unified `MUID_SPEC.md` alongside the implementation. Avoid changing canonical hash or signature inputs without an explicit protocol/profile change and migration plan.


## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-universal-id](https://github.com/Majikah/majik-universal-id)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)