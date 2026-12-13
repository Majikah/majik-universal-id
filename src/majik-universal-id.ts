/**
 * Stable, version-aware Majik Universal ID orchestrator.
 *
 * Unsuffixed creation and mutation workflows use protocol V2. The root
 * deserialization methods are version-aware: historical V1 JSON and bundles
 * are reconstructed with their original V1 verification semantics unless
 * migration is explicitly requested.
 *
 * Direct protocol implementations remain available through the v1 and v2
 * handlers. The handlers never retry a failed V2 verification as V1.
 */
import type { MajikKey } from "@majikah/majik-key";
import type { MajikUser } from "@thezelijah/majik-user";

import { MajikUniversalID as MajikUniversalIDV1 } from "./protocol/v1/majik-universal-id.js";
import { MajikUniversalIDV2 } from "./protocol/v2/majik-universal-id.js";
import { MajikUniversalIDMUID as MajikUniversalIDMUIDV1 } from "./protocol/v1/majik-universal-id-muid.js";
import { MajikUniversalIDMUIDV2 } from "./protocol/v2/majik-universal-id-muid.js";

import type {
  MajikUniversalIDJSON,
  MajikUniversalIDBundle,
  FromJSONOptions,
} from "./core/types.js";
import type {
  CreateUniversalIDV2Options,
  MajikUniversalIDV2JSON,
  MajikUniversalIDV2Bundle,
} from "./protocol/v2/majik-universal-id.js";
import type { MUIDPublicKey, MUIDFileLike } from "./protocol/v1/muid/types.js";
import type { MUIDV2FileLike } from "./protocol/v2/majik-universal-id-muid.js";
import type { MUIDV2PublicKey } from "./protocol/v2/types.js";
import type { KeyId } from "@majikah/majik-key";

/**
 * Identity instance returned by the root orchestrator.
 *
 * The version-aware V2 facade owns the stable identity instance surface and
 * wraps historical V1 domain objects without changing their protocol.
 */
export interface MajikUniversalID extends MajikUniversalIDV2 {}

/**
 * Stable public API for the Majik Universal ID identity domain.
 *
 * New identities are created with protocol V2. Loading is version-aware and
 * preserves V1 records unless migration is explicitly requested.
 *
 * Use MajikUniversalID.v1 or MajikUniversalID.v2 for direct,
 * version-specific workflows. The protocol modules remain the owners of
 * their wire formats and cryptographic behavior.
 */
export class MajikUniversalID {
  /** Current protocol used by unsuffixed creation and mutation operations. */
  static readonly currentProtocolVersion = 2 as const;

  /** Explicit V1 identity implementation for legacy compatibility workflows. */
  static readonly v1 = MajikUniversalIDV1;

  /** Explicit V2 identity implementation and version-aware deserializer. */
  static readonly v2 = MajikUniversalIDV2;

  /** Version-specific binary artifact implementations. */
  static readonly artifacts = Object.freeze({
    v1: MajikUniversalIDMUIDV1,
    v2: MajikUniversalIDMUIDV2,
  });

  /**
   * Create a new identity using the current protocol (V2).
   *
   * @param user - The MajikUser account to bind to the identity.
   * @param key - The unlocked MajikKey that owns and attests the identity.
   * @param options - Account scope and optional Signature V2 profile settings.
   * @returns The version-aware identity instance, backed by a V2 artifact.
   * @throws If identity creation, key binding, or V2 attestation fails.
   */
  static async create(
    user: MajikUser,
    key: MajikKey,
    options: CreateUniversalIDV2Options,
  ): Promise<MajikUniversalID> {
    return (await MajikUniversalID.v2.create(user, key, options)) as MajikUniversalID;
  }

  /**
   * Reconstruct a V1 or V2 identity from full JSON.
   *
   * V1 records remain V1 by default. Pass migrateToV2: true and the
   * matching unlocked key to request a cryptographically re-signed migration.
   *
   * @param input - A full identity JSON object or serialized JSON string.
   * @param options - Optional private-info key and explicit V1-to-V2 migration.
   * @returns The reconstructed identity with its protocol version preserved.
   * @throws If the input is malformed, its integrity fails, or migration fails.
   */
  static async fromJSON(
    input: MajikUniversalIDV2JSON | MajikUniversalIDJSON | string,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalID> {
    return (await MajikUniversalID.v2.fromJSON(input, options)) as MajikUniversalID;
  }

  /**
   * Reconstruct a V1 or V2 identity from canonical Base64 full JSON.
   *
   * @param input - Canonical Base64-encoded UTF-8 identity JSON.
   * @param options - Optional private-info key and explicit migration options.
   * @returns The reconstructed version-aware identity.
   * @throws If Base64, JSON, integrity validation, or migration fails.
   */
  static async fromBase64(
    input: string,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalID> {
    return (await MajikUniversalID.v2.fromBase64(input, options)) as MajikUniversalID;
  }

  /**
   * Reconstruct a V1 or V2 identity from its compact projection and artifact.
   *
   * The bundle version selects the persistence shape. The reconstructed
   * identity retains its original protocol unless explicit migration is
   * requested through options.
   *
   * @param bundle - A version-1 or version-2 compact-plus-artifact bundle.
   * @param options - Optional private-info key and explicit migration options.
   * @returns The reconstructed and cross-validated identity.
   * @throws If the bundle is malformed, inconsistent, or cryptographically invalid.
   */
  static async fromBundle(
    bundle: MajikUniversalIDV2Bundle | MajikUniversalIDBundle,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalID> {
    return (await MajikUniversalID.v2.fromBundle(bundle, options)) as MajikUniversalID;
  }

  /**
   * Extract public keys from either supported MUID container version.
   *
   * @param input - Complete V1 or V2 MUID artifact.
   * @returns Detached public-key entries from the artifact's versioned registry.
   * @throws If the container version or its key registry is invalid.
   */
  static async getPublicKeys(
    input: MUIDFileLike | MUIDV2FileLike,
  ): Promise<MUIDPublicKey[] | MUIDV2PublicKey[]> {
    return MajikUniversalID.v2.getPublicKeys(input);
  }

  /**
   * Resolve a public key from either supported MUID container version.
   *
   * @param input - Complete V1 or V2 MUID artifact.
   * @param namespace - Registered Majik Key namespace to resolve.
   * @returns Detached raw key bytes, or undefined if the namespace is absent.
   * @throws If the container version or key registry is invalid.
   */
  static async getPublicKey(
    input: MUIDFileLike | MUIDV2FileLike,
    namespace: KeyId,
  ): Promise<Uint8Array | undefined> {
    return MajikUniversalID.v2.getPublicKey(input, namespace);
  }

  /**
   * Make version-aware V1 and V2 identity instances pass the root facade's
   * runtime identity check. Returned values remain instances of their concrete
   * protocol implementation classes.
   */
  static [Symbol.hasInstance](value: unknown): boolean {
    return value instanceof MajikUniversalIDV1 || value instanceof MajikUniversalIDV2;
  }

  /** The orchestrator is static-only; create or load identities through its API. */
  private constructor() {}
}
