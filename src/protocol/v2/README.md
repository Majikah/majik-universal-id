# MUID protocol V2

This is the implementation location for the next Majik Universal ID protocol.

The V2 implementation is introduced separately from the existing V1
compatibility implementation. It must not mutate or reinterpret historical
identity v1/v2 records or their Signature V1 attestations.

Important version distinction:

- `protocol/v1` is the legacy SDK implementation and currently contains both
  historical `identity_version: 1` and `identity_version: 2` data paths.
- `protocol/v2` is the next MUID protocol implementation. Its identity
  commitment, signature record, and binary payload versions must be specified
  explicitly and independently.
- The existing MUID container v1 framing remains a V1 compatibility contract.

The V2 implementation is not exported as a supported API until its protocol
and wire format have been implemented and validated. Shared, version-neutral
domain primitives belong under `src/core`.
