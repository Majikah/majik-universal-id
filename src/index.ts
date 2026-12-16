/**
 * Public entry point for Majik Universal ID.
 *
 * The stable root orchestrator defaults new operations to MUID V2 and
 * reconstructs historical V1 records without silently migrating them.
 * Explicit protocol implementations are available from the V1 and V2
 * namespaces and package subpaths.
 */
export { MajikUniversalID } from "./majik-universal-id.js";

export * from "./core/errors.js";
export * from "./core/enums.js";
export type * from "./core/schema.js";
export * from "./core/didit/webhook.js";
export type * from "./core/didit/schema.js";
export type * from "./core/types.js";
export * from "./core/utils.js";
export { DiditWebhookMapperImpl, diditMapper } from "./core/didit/webhook.js";

// Explicit legacy protocol access.
export * as V1 from "./protocol/v1/index.js";
export {
  MajikUniversalID as MajikUniversalIDV1,
  MajikUniversalIDMUID as MajikUniversalIDMUIDV1,
} from "./protocol/v1/index.js";
export type {
  MUIDSigningKeyJSON,
  MUIDPublicKey,
  MUIDPublicKeyEntryJSON,
  MUIDCompactSignatureJSON,
  MUIDPrivateInfoJSON,
  MUIDPrivateInfoEnvelopeJSON,
  MJKMSGV1PrivateInfoJSON,
  MJKMSGV1PrivateInfoCBOR,
  MUIDPrivateInfoCBOR,
} from "./protocol/v1/muid/types.js";

// Latest protocol implementation. The unsuffixed root identity name is the
// stable orchestrator above; the explicit V2 class remains available by name.
export * as V2 from "./protocol/v2/index.js";
export {
  MajikUniversalIDV2,
  MajikUniversalIDMUIDV2,
  MajikUniversalIDMUIDV2 as MajikUniversalIDMUID,
  buildMUIDV2IdentityTranscript,
  MUID_V2_CONTAINER_VERSION,
  MUID_V2_PAYLOAD_VERSION,
  MUID_V2_KEY_SET_VERSION,
  MUID_V2_HEADER_LENGTH,
  MUID_V2_MEDIA_TYPE,
  MUID_V2_FILE_EXTENSION,
  MAX_MUID_V2_PAYLOAD_BYTES,
  MAX_MUID_V2_FILE_BYTES,
} from "./protocol/v2/index.js";
export type {
  CreateUniversalIDV2Options,
  MUIDSignatureProfile,
  MajikUniversalIDV2JSON,
  MajikUniversalIDV2CompactJSON,
  MajikUniversalIDV2Bundle,
  RotateKeyWithSignerV2Options,
  MUIDV2FileLike,
  MajikUniversalIDMUIDV2JSON,
  MajikUniversalIDMUIDV2CBOR,
  MUIDV2IdentityInput,
  MUIDV2SigningKeyJSON,
  MUIDV2PublicKeyEntryJSON,
  MUIDV2PublicKey,
  MUIDV2PrivateInfoCBOR,
} from "./protocol/v2/index.js";
