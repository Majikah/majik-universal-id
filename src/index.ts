/**
 * Public entry point for the Majik Universal ID SDK.
 *
 * The root API remains the 1.x compatibility surface. New protocol versions
 * are implemented and exported from their own versioned entry points.
 */
export * from "./core/errors.js";
export * from "./core/enums.js";
export type * from "./core/schema.js";
export * from "./core/didit/webhook.js";
export type * from "./core/didit/schema.js";
export type * from "./core/types.js";
export * from "./core/utils.js";
export { DiditWebhookMapperImpl, diditMapper } from "./core/didit/webhook.js";
export * from "./protocol/v1/index.js";
