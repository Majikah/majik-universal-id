# API Reference

This file maps the supported public entry points and API groups. Exact TypeScript
signatures, overloads, generic constraints, and detailed parameter contracts
are maintained in the exported declaration files and source JSDoc.

## Package entry points

| Import path | API |
|---|---|
| `@majikah/majik-universal-id` | V2-default identity and artifact APIs, shared core types/utilities/errors, and explicit V1 aliases |
| `@majikah/majik-universal-id/v2` | V2 domain and artifact APIs |
| `@majikah/majik-universal-id/protocol/v2` | Equivalent explicit V2 protocol entry point |
| `@majikah/majik-universal-id/v1` | V1 compatibility domain and artifact APIs |
| `@majikah/majik-universal-id/protocol/v1` | Equivalent explicit V1 protocol entry point |

The root `MajikUniversalID` is a stable, static orchestrator. It defaults new operations to V2, exposes the concrete handlers at `MajikUniversalID.v1` and `MajikUniversalID.v2`, and loads V1 or V2 records without implicit protocol conversion. New V2 identity creation supports named Signature V2 profiles and a separately selected MJKMSG V1 private-info KEM. The root `MajikUniversalIDMUID` name remains the latest V2 artifact parser. Explicit root aliases `MajikUniversalIDV1`, `MajikUniversalIDV2`, `MajikUniversalIDMUIDV1`, and `MajikUniversalIDMUIDV2` remain available.

## Identity creation profiles

`CreateUniversalIDV2Options` extends the common identity options.

| Option | Meaning |
|---|---|
| `signatureProfile` | `hybrid-standard` (default), `hybrid-light`, `pq-hybrid-compact`, `maximum-pq`, or `custom`. |
| `signatureAlgorithms` | Explicit Majik Key algorithm identifiers. Required for `custom`; mutually exclusive with a named non-custom profile. |
| `hashAlgorithm` | MajikHash identifier for the canonical identity transcript. |
| `privateInfoKemKeyId` | ML-KEM-512, ML-KEM-768, or ML-KEM-1024 for new MJKMSG V1 private information. Defaults to ML-KEM-768. |

The four core identity keys (X25519, Ed25519, ML-KEM-768 and ML-DSA-87)
remain registered for each profile. Missing selected signer keys cause
creation or re-attestation to fail. Re-attestation preserves the active
Signature V2 algorithm list.

## Versioned private information

New MUID V2 identities store private information as:

```ts
{
  format: "mjkmsg-v1",
  bytes: "<canonical padded Base64 of native MJKMSG V1 bytes>"
}
```

The V2 CBOR payload stores `bytes` as a native CBOR byte string. The MJKMSG
recipient must bind to the identity's registered X25519 key and selected KEM
public-key fingerprint. Historical MUID V1 and V2 artifacts containing MajikEnvelope V3 private
information remain readable. Both MUID container generations can carry the
tagged MJKMSG V1 subdocument; their outer protocol versions remain unchanged.

## Domain identity

### Root orchestrator — `MajikUniversalID`

The root class is a static, version-aware orchestrator. Unsuffixed creation
uses V2. Its deserialization methods delegate to the version-aware V2 facade,
which preserves V1 records and bundles on their original protocol unless
migration is explicitly requested.

| API | Use |
|---|---|
| `currentProtocolVersion` | Default protocol used for new identities (currently 2) |
| `v1`, `v2` | Direct access to the explicit V1 and V2 domain implementations |
| `artifacts.v1`, `artifacts.v2` | Matching V1 and V2 binary artifact parsers |
| `create(user, key, options)` | Create a new V2-attested identity |
| `fromJSON(value, options?)` | Reconstruct V1 or V2 full JSON; optionally migrate V1 |
| `fromBase64(value, options?)` | Reconstruct from Base64 full JSON |
| `fromBundle(bundle, options?)` | Reconstruct a versioned compact projection and artifact |
| `getPublicKeys(input)`, `getPublicKey(input, namespace)` | Inspect V1 or V2 artifact key registries |

### Returned identity instance — `MajikUniversalID` / `MajikUniversalIDV2`

Factory and deserialization calls return the version-aware V2 facade. It
retains the protocol of a loaded V1 identity until explicit migration.

| API | Use |
|---|---|
| `protocolVersion`, `protocolArtifact` | Inspect the active protocol and authoritative artifact |
| `migrateToV2(key)` | Explicitly migrate a loaded V1 identity using its matching unlocked key |
| `toJSON()`, `toBase64()` | Export the full compatibility representation |
| `toCompact()` | Export the queryable database projection |
| `toMUID()`, `toMUIDBytes()` | Export the version-appropriate binary artifact |
| `toBundle()` | Export split persistence |
| `signContent()`, `verifyContent()`, `verifyText()` | Content signing and verification |
| `signFile()`, `verifyFile()` | File signing and verification |
| `addPublicKey()`, `updatePublicKey()`, `removePublicKey()` | Mutate the namespaced key set and re-attest |
| `updateUsername()`, `clearUsername(key)` | Make a signed username change |
| `rotateKey()`, `rotateKeyWithSigner()` | Rotate identity keys with managed or external signer flows |
| `decryptPrivate()`, `sharePrivate()` | Decrypt or share encrypted private information |
| `validate()`, `verifyIdentityAttestationAsync()` | Inspect local consistency and verify the V2 identity attestation |

`toPublicView()` returns the public profile together with the current versioned `signing_key_set` registry for algorithm-agile verification. The legacy `signing_key` projection remains present for V1 clients. `rotateKey()` and `rotateKeyWithSigner()` include the newly attested V2 registry in `newGeneration.signing_key_set`, allowing the server-owned generation ledger to retain historical algorithm-indexed public keys.

The facade also exposes the retained profile, consent, verification, Didit,
and settings lifecycle methods. On V2 identities, any operation that changes a
signed claim or key registry must create and verify a replacement attestation.
A property assignment to `username` is available only for historical V1
objects; use `updateUsername(username, key)` or `clearUsername(key)` for V2.

### Explicit V1 domain API

Import from `@majikah/majik-universal-id/v1` or use the root
`MajikUniversalIDV1` alias. This preserves historical identity hash profiles,
Signature V1 semantics, and existing V1 serialized formats.

## Binary artifact

### `MajikUniversalIDMUID` / `MajikUniversalIDMUIDV2`

The root `MajikUniversalIDMUID` parser handles MUID V2. Use `MajikUniversalID.artifacts.v1` or the explicit V1 export for historical V1 artifacts.

| API | Use |
|---|---|
| `fromDocument(document)` | Validate and create an artifact from a logical V2 document |
| `from(input)` | Parse a V2 artifact from Blob, Uint8Array, or ArrayBuffer |
| `isMUID(input)`, `getVersion(input)` | Inspect container identity and version |
| `getPublicKeys(input)`, `getPublicKey(input, namespace)` | Read registered public keys |
| `toJSON()` | Return a detached logical JSON document |
| `buildIdentityTranscript()` | Build the canonical signed V2 identity transcript |
| `verifyIdentityAttestation()` | Verify the embedded Signature V2 identity attestation |
| `toCBOR()`, `toBytes()`, `toBlob()` | Encode the artifact |
| `fileExtension`, `mediaType` | Read artifact metadata |

Artifact parsing validates structure and schema. It does not create an
independent trust anchor. Applications must compare embedded signer keys with
an independently trusted account or key registry.

For V1 artifacts, import `MajikUniversalIDMUIDV1` from the root or
`MajikUniversalIDMUID` from the `/v1` entry point.

## V2 wire and schema exports

The V2 entry point exports `buildMUIDV2IdentityTranscript`, binary framing
and size constants, and the V2 document, key-set, and bundle types. The
normative field layouts and limits are in [MUID_SPEC.md](./MUID_SPEC.md).

## Shared core API

The root package also exports shared domain enums, schema types, validation
and verification results, error classes and type guards, Didit webhook
schemas/mappers, hashing and serialization utilities, and the singleton
`diditMapper`. These are documented at their declarations in `src/core`;
this reference does not replace the exported TypeScript types or their JSDoc.

## Serialization and trust guidance

- Use `toBundle()` and `fromBundle()` for split persistence; compact JSON
  alone is not a complete identity.
- Treat input JSON and binary artifacts as untrusted until reconstructed
  through the domain API and checked against an independent trust source.
- A V1 load remains V1 unless migration is explicitly requested.
- V1-to-V2 migration requires the matching unlocked `MajikKey` and does not
  mutate the source JSON, bundle, or bytes.
- Decrypted personal information is memory-only and must never be persisted
  in a MUID representation.

See [README.md](./README.md) for examples and
[MUID_SPEC.md](./MUID_SPEC.md) for the normative protocol contract.
