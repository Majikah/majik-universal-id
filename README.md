# Majik Universal ID

[![npm version](https://img.shields.io/npm/v/@majikah/majik-universal-id)](https://www.npmjs.com/package/@majikah/majik-universal-id) [![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-universal-id)](https://www.npmjs.com/package/@majikah/majik-universal-id) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://opensource.org/license/apache-2-0) [![TypeScript](https://img.shields.io/badge/TypeScript-supported-blue)](https://www.typescriptlang.org/)

**Majik Universal ID (MUID) 1.0** is the first major release of Majikah's cryptographically anchored identity SDK. It provides a portable identity model bound to a Majik Key, hybrid identity attestation, encrypted private information, and a versioned binary artifact for compact persistence and transfer.

This release establishes the MUID v1 binary container and CBOR payload format, the MUID v2 identity hash and key-set model, split database/object-storage persistence, and defensive parsing for untrusted identity input. The container version and identity version are independent: a MUID v1 binary artifact can carry a v2 identity.

> **Release:** 1.0.0  
> **Package:** `@majikah/majik-universal-id`  
> **License:** Apache-2.0

---
## Table of Contents
- [Majik Universal ID](#majik-universal-id)
  - [Table of Contents](#table-of-contents)
  - [What it provides](#what-it-provides)
  - [Architecture at a glance](#architecture-at-a-glance)
  - [Protocol version layout](#protocol-version-layout)
  - [Installation](#installation)
  - [Core concepts](#core-concepts)
    - [Identity versions](#identity-versions)
    - [Key binding and fingerprint](#key-binding-and-fingerprint)
    - [Private information](#private-information)
  - [Quick start](#quick-start)
  - [Recommended persistence: compact row + private artifact](#recommended-persistence-compact-row--private-artifact)
    - [1. Create the bundle](#1-create-the-bundle)
    - [2. Reconstruct and verify](#2-reconstruct-and-verify)
  - [Full JSON and Base64 compatibility](#full-json-and-base64-compatibility)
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
  - [Related packages](#related-packages)
  - [Contributing](#contributing)
  - [License](#license)
  - [Author](#author)
  - [Contact](#contact)


---

## What it provides

- **Cryptographic identity binding.** A MajikUniversalID binds a MajikUser account to a MajikKey public-key identity and account scope.
- **Hybrid identity attestation.** Identity v2 uses Ed25519 and ML-DSA-87 through Majik Signature. Both signature components must verify.
- **Versioned public-key sets.** A namespaced key set records the classic and post-quantum public keys associated with the identity.
- **Encrypted private information.** Private personal information is encrypted into a MajikEnvelope using ML-KEM-768 recipient encryption. Decrypted values are memory-only and excluded from persisted representations.
- **Compact persistence.** Store a small queryable JSON projection in the database and the accompanying `.muid` artifact in private object storage.
- **Portable binary format.** A fixed header and CBOR payload encode cryptographic values as byte strings instead of Base64 text.
- **Compatibility.** Legacy v1 identity hashes and full JSON/Base64 serialization remain supported.
- **Key-generation history.** Rotation APIs support normal MajikKey signers and native/secure-keystore signer callbacks.

## Architecture at a glance

MUID has two related but distinct layers:

| Layer | Purpose | Main API |
|---|---|---|
| Domain identity | Identity lifecycle, integrity, attestation, private information, signing and verification | `MajikUniversalID` |
| Binary artifact | Framing, CBOR encoding and structural parsing | `MajikUniversalIDMUID` |
| Compact persistence | Queryable database projection | `toCompact()` |
| Split persistence | Compact projection plus companion artifact | `toBundle()`, `fromBundle()` |

The `.muid` parser validates the container and its schema. **Parsing a valid artifact is not, by itself, an identity trust decision.** Reconstruct a domain identity with `MajikUniversalID.fromBundle()` to cross-check the compact record, verify the integrity hash, and verify the hybrid identity attestation.

## Protocol version layout

The implementation is organized by protocol generation:

- `src/protocol/v1` contains the current 1.x SDK implementation, including its
  historical identity v1/v2 record handling and the MUID container/payload v1
  codec.
- `src/protocol/v2` contains the new V2 binary artifact codec, V2 key-set
  schema, canonical identity transcript, and Majik Signature V2 attestation
  adapter. It does not reinterpret legacy records.
- The explicit `@majikah/majik-universal-id/v2` and
  `@majikah/majik-universal-id/protocol/v2` entry points expose the V2
  artifact API. The root entry point remains the V1 compatibility surface.
- The V2 framing, payload, key registry, attestation and transcript are
  specified in [MUID_V2_SPEC.md](./MUID_V2_SPEC.md).
- The V2 artifact layer is implemented independently; the existing
  `MajikUniversalID` lifecycle and default bundle/creation path remain V1
  until a separate domain-integration change.
- `src/core` contains shared domain, schema, validation, Didit, and utility
  code that is not owned by a single wire protocol.

The package root remains the 1.x compatibility entry point. Consumers may also
import the same stable V1 API explicitly from `@majikah/majik-universal-id/v1`.
The V2 source entry point is versioned independently; it becomes available to
installed-package consumers when this protocol release is published.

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

MUID distinguishes the identity cryptographic profile from the binary container:

- **Identity v1** uses the original SHA3-512 hash construction over the identity coordinates and four core public keys. Records without an `identity_version` marker are treated as legacy v1.
- **Identity v2** uses a versioned, namespaced public-key set and a domain-separated SHA3-512 identity hash. The hash commits to the identity coordinates, normalized key set, and encrypted private-envelope digest. A hybrid Ed25519 + ML-DSA-87 attestation signs the identity commitment.
- **Container v1 / payload v1** describe the `.muid` framing and CBOR schema. They do not imply that the contained identity uses identity v1.

Legacy hashes are verified through the original v1 path. Loading or exporting a legacy record does not silently rewrite its hash into v2.

### Key binding and fingerprint

The identity's public-key set includes the core keys:

| Identifier | Algorithm | Purpose |
|---|---|---|
| `classic:x25519` | X25519 | Key agreement / envelope recipient identity |
| `classic:ed25519` | Ed25519 | Classical signature component |
| `pq:ml-kem-768` | ML-KEM-768 | Post-quantum key encapsulation |
| `pq:ml-dsa-87` | ML-DSA-87 | Post-quantum signature component |

The Majik Key fingerprint is the Base64-encoded SHA-256 digest of the raw X25519 public key. The fixed legacy `signing_key` projection remains available for compatibility, while identity v2 commits to the full namespaced key set.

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



### Private information

Private personal information is encrypted before persistence. The stored representation contains the encrypted MajikEnvelope, not the decrypted profile. A successful decryption populates an in-memory value for the current instance only.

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
console.log(identity.identityVersion); // 2 for newly created identities
console.log(identity.tier);
console.log(identity.signingKey.fingerprint);
```

Newly created identities use the current v2 identity profile. Do not construct a domain object from untrusted JSON without using the SDK reconstruction methods.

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
interface MajikUniversalIDBundle {
  version: 1;
  compact: MajikUniversalIDCompactJSON;
  muid: Uint8Array;
}
```

The compact projection contains identity coordinates, profile and verification metadata, settings, hash, and minimal key metadata. It deliberately omits the namespaced key set, full signature projection, and encrypted private-info envelope.

### 2. Reconstruct and verify

```typescript
const restored = await MajikUniversalID.fromBundle({
  version: 1,
  compact: databaseRecord,
  muid: artifactBytes,
});

// fromBundle validates the pairing, integrity hash and v2 attestation.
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

The SDK retains legacy v1 hash verification. Use the full JSON path for full records only; use `fromBundle()` for compact database rows plus `.muid` artifacts.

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

To share private information, use `sharePrivate()` with the bound unlocked sender key and the recipients' public Majik Keys. The returned value is a MajikEnvelope scanner string; distribute it only through an authorized channel.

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

The binary container is independent of the domain model.

| Header field | Size | Description |
|---|---:|---|
| Magic | 4 bytes | ASCII `MUID` |
| Container version | 1 byte | Currently `0x01` |
| Reserved flags | 1 byte | Must be `0x00` |
| Payload length | 4 bytes | Unsigned big-endian CBOR byte length |
| Payload | Variable | Exactly one CBOR data item |

The payload contains a namespaced key set, a compact hybrid identity signature, and an optional encrypted MajikEnvelope v3. Cryptographic values are CBOR byte strings. The registered media type is `application/vnd.majikah.muid`; the file extension is `.muid`.

The parser rejects unsupported framing, malformed CBOR, trailing data, invalid UTF-8, excessive nesting, and oversized input. Current limits are defined in `src/core/muid/constants.ts`.

See [MUID_SPEC.md](./MUID_SPEC.md) for the wire-format specification.

### Low-level artifact API

```typescript
import { MajikUniversalIDMUID } from "@majikah/majik-universal-id";

const artifact = await MajikUniversalIDMUID.from(artifactBytes);
const document = artifact.toJSON();
const bytes = artifact.toBytes();
```

`MajikUniversalIDMUID.from()` performs structural parsing only. Use `MajikUniversalID.fromBundle()` to verify and reconstruct an identity before relying on it.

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

The exported TypeScript declarations and JSDoc are the reference for method signatures and detailed types. The main public APIs are:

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

- Package release: **1.0.0**.
- Binary container version: **1**.
- CBOR payload version: **1**.
- Identity cryptographic profiles: legacy **v1** and current **v2**.
- Legacy full JSON and Base64 APIs remain supported.

The container/payload versions and identity version are separate compatibility coordinates. Future protocol changes should preserve this separation and be specified before the corresponding writer or parser behavior changes.

## Related packages

- [Majik Key](https://github.com/Majikah/majik-key) — key creation, key management and public-key bundles.
- [Majik Signature](https://github.com/Majikah/majik-signature) — hybrid content signatures and verification.
- [Majik Envelope](https://github.com/Majikah/majik-envelope) — encrypted message and private-information envelopes.
- [Majik User](https://github.com/jedlsf/majik-user) — account/user model.

## Contributing

Issues and pull requests are welcome. For protocol changes, update the relevant tests and `MUID_SPEC.md` alongside the implementation. Avoid changing canonical hash or signature inputs without an explicit identity-version migration plan.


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