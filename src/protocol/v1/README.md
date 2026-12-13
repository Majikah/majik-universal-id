# MUID protocol V1

This directory contains the existing Majik Universal ID 1.x implementation and
its compatibility contracts.

It includes historical identity records marked `identity_version: 1` and
`identity_version: 2`, as well as the existing MUID container version 1 and
CBOR payload version 1. Those version numbers describe different layers and
must not be conflated with the source directory name.

All signing, verification, file operations, and identity attestations in this
implementation explicitly use Majik Signature V1. The implementation uses
Majik Key's registry-based key accessors while preserving the historical key
projection and serialized formats.

Do not add new identity-profile semantics here. New protocol work belongs in
`src/protocol/v2`; shared domain primitives remain under `src/core`.
