/**
 * Majik Universal ID protocol V1.
 *
 * This namespace contains the existing 1.x identity model, its historical
 * identity v1/v2 representations, and the MUID container/payload v1 codec.
 * The implementation is frozen to Majik Signature v1 semantics for persisted
 * compatibility, even when consumed with Majik Signature 2.x.
 */
export { MajikUniversalID } from "./majik-universal-id.js";
export { MajikUniversalIDMUID } from "./majik-universal-id-muid.js";
export * from "./muid/constants.js";
export * from "./muid/input.js";
export type * from "./muid/types.js";
export * from "./muid/cbor.js";
export * from "./muid/cbor-wire.js";
