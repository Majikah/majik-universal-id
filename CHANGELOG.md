# Changelog

All notable changes to this project are documented here.

## [2.0.0] - Unreleased

### Added

- MUID protocol V2 as the default root identity and artifact API.
- A versioned binary container and CBOR payload carrying identity ownership,
  tenant scope, username, creation timestamp, namespaced key registry, and
  Signature V2 identity attestation.
- A domain-separated canonical identity transcript with MajikHash algorithm
  selection through the Signature V2 record.
- Split-persistence V2 bundles with a compact database projection and
  authoritative companion .muid artifact.
- Explicit V1-to-V2 migration using the matching unlocked MajikKey, with
  compatibility re-signing, independent V2 attestation, verification before
  state replacement, and idempotent handling of already-V2 identities.
- Bounded input validation and adversarial regression coverage across V1/V2
  codecs, domain reconstruction, and migration flows.
- Expanded JSDoc coverage and a unified protocol specification.
- A stable root orchestrator with explicit V1/V2 domain handlers and version-specific artifact handlers.
- Four named Signature V2 identity profiles (Hybrid Standard, Hybrid Light,
  PQ Hybrid Compact, and Maximum PQ), plus an explicit custom-algorithm mode.
- New MUID V2 private-information writes using MJKMSG V1 with selectable
  ML-KEM-512/768/1024 (ML-KEM-768 by default).

### Changed

- Root MajikUniversalID and MajikUniversalIDMUID exports now refer to
  protocol V2.
- New identities and V2 content/file operations use Majik Signature V2.
- MUID V2 CBOR stores MJKMSG V1 private-info bytes as a native CBOR byte
  string; the JSON projection uses a `mjkmsg-v1` discriminator and Base64.
- V2 full JSON keeps a Signature V1 compatibility bridge while muid_v2
  is authoritative for the V2 key registry, encrypted private info, and
  identity attestation.
- The SDK requires Node.js 24 or later.

### Compatibility

- Historical identity_version 1 and identity_version 2 records,
  Signature V1 attestations, MUID container/payload V1, and version-1 bundles
  remain supported through the version-aware root facade and explicit V1 API.
- Loading a V1 record does not silently migrate or re-sign it.
- V2 migration is explicit and cannot be completed from public-only key
  material.
- Historical MUID V1 and V2 artifacts containing MajikEnvelope V3 remain
  readable; both container generations can carry the tagged MJKMSG V1 subdocument.

### Release status

This entry describes the 2.0.0 release-candidate scope. It is not a statement
that the package has been published. Update this section with the final release
date and any changes made after pre-release validation.
