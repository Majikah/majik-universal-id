/**
 * Public entry point for the Majik Universal ID SDK.
 *
 * Re-exports the domain model, schema and result types, error classes,
 * utility helpers, and versioned MUID binary protocol adapters.
 */
// ── Errors ──────────────────────────────────────────────────────────────────
export * from "./core/errors.js";

// ── Schema enums ──────────────────────────────────────────────────────────────
export * from "./core/enums.js";

// ── Schema types ──────────────────────────────────────────────────────────────
export type * from "./core/schema.js";

// ── Didit webhook ─────────────────────────────────────────────────────
export * from "./core/didit/webhook.js";
export type * from "./core/didit/schema.js";

// ── Class-layer types ────────────────────────────────────────────────────────
export type * from "./core/types.js";

// ── Utilities (for advanced use) ───────────────────────────────────────────────
export * from "./core/utils.js";

// ── Mapper (for advanced use — build your own webhook handler) ────────────────
export { DiditWebhookMapperImpl, diditMapper } from "./core/didit/webhook.js";

// ──  Main SDK ───────────────────────────────────────────────
export * from "./majik-universal-id.js";

// ── MUID v1 binary protocol ─────────────────────────────────────────────────
export * from "./core/muid/constants.js";
export * from "./core/muid/input.js";
export type * from "./core/muid/types.js";
export * from "./core/muid/cbor.js";
export * from "./core/muid/cbor-wire.js";
export * from "./majik-universal-id-muid.js";
