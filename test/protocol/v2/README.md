# MUID protocol V2 tests

These tests exercise the current protocol V2 implementation and its security
boundaries. They are intentionally separate from the frozen V1 test suite.

Coverage includes:

- V2 binary header framing, byte offsets, size bounds, Blob/ArrayBuffer input,
  and strict V1/V2 container separation.
- CBOR schema validation, canonical byte encodings, key registry limits,
  duplicate/unknown namespace rejection, and deterministic malformed-input
  mutation cases.
- Canonical identity transcript construction and binding between identity
  claims, key registry, encrypted envelope, signer fingerprint, and
  Signature V2 content hash.
- Domain creation, full JSON and split-bundle round trips, content/file
  signing, key-set and username mutation, and verification behavior.
- V1 compatibility loading and explicit V1-to-V2 migration, including
  wrong/locked key rejection, migration idempotency, and atomicity when
  validation fails.

Run the suites with:

~~~bash
npm run test:v2
npm run test:v1
npm test
~~~

The V1 implementation and its historical fixtures remain under
`test/protocol/v1`. Update the relevant protocol tests and unified
[specification](../../../MUID_SPEC.md) whenever wire or migration semantics change.
