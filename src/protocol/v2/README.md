# MUID protocol V2

MUID V2 is the current protocol and the package-root default. It is distinct
from historical `identity_version` values, container/payload versions,
Majik Signature versions, and MajikEnvelope versions. See the unified
[MUID protocol specification](../../../MUID_SPEC.md) for the normative V1/V2
comparison and wire contract.

## Domain API

The stable root `MajikUniversalID` orchestrator delegates new identities to the V2 domain handler. Callers may also use the explicit `MajikUniversalID.v2` handler or the `/v2` package entry point. New identities use the V2 domain facade:

~~~typescript
import { MajikUniversalID } from "@majikah/majik-universal-id";
import type { MajikUser } from "@thezelijah/majik-user";
import type { MajikKey } from "@majikah/majik-key";

declare const user: MajikUser;
declare const key: MajikKey; // unlocked

const identity = await MajikUniversalID.create(user, key, {
  account_id: "tenant-or-account-id",
});

console.log(identity.protocolVersion); // 2
~~~

The default identity attestation uses hybrid Ed25519 + ML-DSA-87. Callers may
select another registered signing profile and a registered MajikHash
algorithm. The canonical V2 identity transcript commits the identity ID,
MajikUser ID, tenant/account scope, username, creation timestamp, namespaced
public-key registry, and encrypted private-info envelope.

The facade exposes content and file signing/verification, signed username and
key-set mutations, key rotation, private-info handling, verification/Didit
lifecycle methods, compact persistence, and bundle reconstruction. Every V2
mutation that changes a signed claim or registry builds and verifies a
replacement artifact before committing state.

## Wire artifact

The V2 binary artifact uses container version 2 and CBOR payload version 2.
It stores a version-2 namespaced public-key registry and a complete
Majik Signature V2 record as a CBOR byte string. Its identity attestation
commits to the domain-separated canonical transcript. Optional encrypted
private info remains MajikEnvelope v3 with ML-KEM-768 in this release; MUID
V2 does not claim KEM agility.

## Split persistence

Use `toBundle()` to keep the database projection and the private binary
artifact separate:

~~~typescript
const bundle = identity.toBundle();
// Persist bundle.compact as the queryable database projection.
// Persist bundle.muid as the companion private binary artifact.

const restored = await MajikUniversalID.fromBundle(bundle);
if (!restored.validate().is_valid) {
  throw new Error("MUID V2 identity validation failed");
}
~~~

The compact projection does not duplicate the complete key registry or
encrypted private envelope. A small Signature V1 compatibility bridge is
retained only to reconstruct the existing profile/Didit domain model; the
V2 artifact remains authoritative and is cryptographically verified during
full-JSON and bundle reconstruction.

## V1 compatibility and migration

The root facade can load historical V1 JSON records and version-1 bundles
without silently converting or re-signing them. Use
`MajikUniversalIDV1` and `MajikUniversalIDMUIDV1`, or the explicit
`/v1` package path, for version-specific legacy work.

Migration is explicit and requires the matching unlocked private key:

~~~typescript
const migrated = await MajikUniversalID.fromBundle(legacyBundle, {
  key: boundUnlockedKey,
  migrateToV2: true,
});

// Or migrate an identity already loaded through the root facade.
await legacyIdentity.migrateToV2(boundUnlockedKey);
~~~

For a historical identity hash profile 1, migration reissues the compatibility
Signature V1 projection and then creates a separate Signature V2 attestation.
Both are verified before the facade switches to V2. A public-only artifact
cannot be re-signed; the original matching private key is required. The
original bundle and its bytes are not modified.
