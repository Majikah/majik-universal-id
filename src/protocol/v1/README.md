# MUID protocol V1 — compatibility implementation

This directory contains the frozen Majik Universal ID 1.x implementation and
its compatibility contracts.

It supports historical domain records marked `identity_version: 1` and
`identity_version: 2`, together with MUID container version 1 and CBOR
payload version 1. These are independent version coordinates; none of them
identifies the current domain protocol generation by itself.

Identity attestations, content signatures, file signatures, and historical
verification use Majik Signature V1 semantics. This remains true when the
application's dependency graph contains Majik Signature 2.x: this code calls
the explicit V1 handler so existing serialized records are not reinterpreted
using V2 defaults.

The V1 implementation is retained for:
- reading and verifying existing V1 JSON records and binary artifacts;
- reconstructing version-1 split-persistence bundles;
- compatibility workflows that must preserve historical Signature V1
  behavior.

Do not introduce new identity-profile or wire semantics here. New protocol
work belongs in `src/protocol/v2`; shared domain primitives remain under
`src/core`.

The normative container, payload, registry, signature and migration rules for
both generations live in the unified [MUID protocol specification](../../../MUID_SPEC.md).
