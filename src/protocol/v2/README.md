# MUID protocol V2

MUID V2 is the current identity protocol and the package-root default. It is
independently versioned from historical identity hash versions, Majik
Signature, MajikEnvelope, and the binary container/payload schemas.

## Domain API

New identities use the V2 domain facade:

```typescript
import { MajikUniversalID } from "@majikah/majik-universal-id";
import type { MajikUser } from "@thezelijah/majik-user";
import type { MajikKey } from "@majikah/majik-key";

declare const user: MajikUser;
declare const key: MajikKey; // unlocked

const identity = await MajikUniversalID.create(user, key, {
  account_id: "tenant-or-account-id",
});

console.log(identity.protocolVersion); // 2
```

The root facade creates a V2 identity attestation with Majik Signature V2.
The default signature profile is hybrid Ed25519 + ML-DSA-87; callers may
select another registered signing profile and a registered MajikHash
algorithm. MUID V2 commits the user ID, account/tenant ID, username, creation
timestamp, versioned public-key registry, and encrypted private-info envelope.

The public APIs provide V2 content signing and verification, file signing and
verification, signed username/key-set mutations, rotation, compact
persistence, and bundle reconstruction. V2 writes prepare a replacement
artifact and verify its attestation before committing identity state.

## Wire artifact

The V2 binary artifact uses:

- container version 2 and CBOR payload version 2;
- a versioned namespaced public-key registry;
- a complete Majik Signature V2 record encoded as a CBOR byte string;
- a domain-separated, length-prefixed canonical identity transcript;
- optional encrypted MajikEnvelope v3 private information.

The private-info subdocument remains MajikEnvelope v3 in this revision and
continues to use ML-KEM-768. MUID V2 does not claim that envelope encryption
is algorithm-agile.

See [MUID_V2_SPEC.md](../../MUID_V2_SPEC.md) for the normative wire contract.

## Split persistence

For database and private object storage, use `toBundle()`:

```typescript
const bundle = identity.toBundle();
// Persist bundle.compact as the queryable database projection.
// Persist bundle.muid as the companion private binary artifact.

const restored = await MajikUniversalID.fromBundle(bundle);
if (!restored.validate().is_valid) {
  throw new Error("MUID V2 identity validation failed");
}
```

The compact projection does not duplicate the full key registry or encrypted
private envelope. A small Signature V1 compatibility bridge is retained to
rehydrate the existing profile/Didit domain model; it is not the authoritative
V2 attestation. The V2 artifact is authoritative and is cryptographically
verified during full JSON and bundle reconstruction.

## V1 compatibility

The old domain model, historical identity hash profiles, Signature V1
attestations, and MUID container/payload V1 remain frozen under
`@majikah/majik-universal-id/v1`. The root facade can load a historical V1
JSON record or version-1 persistence bundle and continues to use V1 semantics
for that identity. It does not silently convert or re-sign it.

Use `MajikUniversalIDV1` and `MajikUniversalIDMUIDV1` for explicit legacy
workflows. New V2 operations never downgrade an invalid V2 signature to V1.


## Migrating legacy V1 records to protocol V2

The V2-default root API parses and validates historical V1 JSON records and
split bundles. Loading a legacy record preserves its original V1 protocol by
default; parsing alone never re-signs or silently upgrades an identity.

To migrate while loading a V1 bundle, pass the unlocked `MajikKey` that matches
the existing identity signer and explicitly enable migration:

```ts
const identity = await MajikUniversalID.fromBundle(legacyBundle, {
  key: boundUnlockedKey,
  migrateToV2: true,
});

if (identity.protocolVersion !== 2) {
  throw new Error("Expected the legacy identity to be migrated to MUID V2");
}
```

The same option is available on `fromJSON()`, and an already-loaded V1 facade
can be migrated with `await identity.migrateToV2(boundUnlockedKey)`.

For a historical V1 identity-hash profile, migration upgrades and re-signs
the compatibility identity hash, then issues and verifies a separate Majik
Signature V2 attestation over the canonical V2 identity transcript. The
facade switches to V2 only after both verification steps succeed. A public-only
legacy artifact cannot be re-signed; the matching unlocked private key is
required. The original bundle object and bytes are not modified.
