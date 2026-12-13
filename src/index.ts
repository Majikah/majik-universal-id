/**
 * Public entry point for Majik Universal ID.
 *
 * The root API uses MUID protocol V2 for new identities and operations.
 * Historical protocol V1 is available explicitly from the /v1 entry point
 * and through the V1 namespace.
 */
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
} from "./protocol/v1/muid/types.js";

// Latest protocol is the default root API.
export * as V2 from "./protocol/v2/index.js";
export * from "./protocol/v2/index.js";
