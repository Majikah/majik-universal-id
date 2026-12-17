/**
 * Version-aware Majik Universal ID domain facade.
 *
 * New identities use the MUID V2 artifact and Majik Signature V2 attestation.
 * Historical records remain loadable through the explicit V1 domain model.
 * The internal V1 model is retained as a compatibility projection for
 * existing profile, Didit, consent, and settings lifecycle behavior.
 */
import { KeyId, type MajikKey } from "@majikah/majik-key";
import {
  MajikSignature,
  MajikSignatureRecordV2,
  SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
  SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS,
  SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
  SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS,
  type MajikSignatureJSON,
  type MajikSignatureV2JSON,
  type SignOptionsV2,
  type ExpectedSignerV2,
  type VerificationResultV2,
  type HashAlgorithmId,
  type SignFileV2Options,
  type VerifyFileV2Options,
  type SignFileV2Result,
  type FileVerificationV2,
  type FileLike,
} from "@majikah/majik-signature";
import type { MajikUser } from "@thezelijah/majik-user";
import type { MUIDPrivateInfoEnvelopeJSON } from "../../core/schema.js";

import { MajikUniversalID as MajikUniversalIDV1 } from "../v1/majik-universal-id.js";
import { MajikUniversalIDMUIDV2 } from "./majik-universal-id-muid.js";
import { buildMUIDV2IdentityTranscript } from "./cbor-wire.js";
import type {
  MUIDV2SigningKeyJSON,
  MUIDV2PublicKey,
} from "./types.js";
import {
  assertSafeJSONInput,
  assertSafeJSONString,
  decodeCanonicalBase64JSON,
} from "../v1/muid/input.js";
import { MAX_MUID_JSON_BYTES } from "../v1/muid/constants.js";
import { MAX_MUID_V2_FILE_BYTES } from "./constants.js";

import type {
  CreateUniversalIDOptions,
  FromJSONOptions,
  ContentVerificationResult,
  UniversalIDValidationResult,
  MajikUniversalIDJSON,
  MajikUniversalIDCompactJSON,
  MajikUniversalIDBundle,
  DecryptPrivateResult,
  SharePrivateOptions,
  WebhookProcessResult,
} from "../../core/types.js";
import type {
  MajikIDSignature,
  MajikKeyPublicBundle,
  KeyGenerationRecord,
  RotationReason,
  MajikIDPublicView,
  ConsentEntry,
  MajikIDSettings,
} from "../../core/schema.js";
import type { DiditStage } from "../../core/enums.js";
import type {
  MUIDSigningKeyJSON,
  MUIDPublicKey,
} from "../v1/muid/types.js";
import type {
  DiditWebhookPayload,
  DiditWebhookHeaders,
  DiditMapperResult,
} from "../../core/didit/schema.js";
import { SignatureAlgorithm } from "../../core/enums.js";
import {
  base64ToBytes,
  bytesToBase64,
  objectToBase64,
  computeMUIDPrivateInfoHash,
  computeMUIDIdentityHashV2,
} from "../../core/utils.js";

/** Named identity-signing profiles backed directly by Majik Signature's immutable presets. */
export type MUIDSignatureProfile =
  | "hybrid-standard"
  | "hybrid-light"
  | "pq-hybrid-compact"
  | "maximum-pq"
  | "custom";

/** Options for creating a protocol V2 identity, including encryption and Signature V2 profiles. */
export interface CreateUniversalIDV2Options extends CreateUniversalIDOptions {
  /** Named signature profile; defaults to hybrid-standard. */
  signatureProfile?: MUIDSignatureProfile;
  /** Explicit algorithms; supplying these without a named profile selects custom mode. */
  signatureAlgorithms?: readonly KeyId[];
  /** Selected identity-transcript digest. Omit to use the Majik Signature V2 default. */
  hashAlgorithm?: HashAlgorithmId;
}

const MUID_SIGNATURE_PROFILE_ALGORITHMS: Readonly<Record<Exclude<MUIDSignatureProfile, "custom">, readonly KeyId[]>> = Object.freeze({
  "hybrid-standard": SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
  "hybrid-light": SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS,
  "pq-hybrid-compact": SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
  "maximum-pq": SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS,
});

function resolveMUIDSignatureAlgorithms(
  options: Pick<CreateUniversalIDV2Options, "signatureProfile" | "signatureAlgorithms">,
): readonly KeyId[] {
  if (options.signatureAlgorithms) {
    if (options.signatureProfile && options.signatureProfile !== "custom") {
      throw new TypeError("Specify either signatureProfile or signatureAlgorithms, not both");
    }
    if (options.signatureAlgorithms.length === 0) {
      throw new TypeError("Custom signature profile must contain at least one algorithm");
    }
    return options.signatureAlgorithms;
  }
  const profile = options.signatureProfile ?? "hybrid-standard";
  if (profile === "custom") {
    throw new TypeError("The custom signature profile requires signatureAlgorithms");
  }
  return MUID_SIGNATURE_PROFILE_ALGORITHMS[profile];
}

/** Full JSON persistence shape for a V2 identity. The `muid_v2` field is the authoritative V2 artifact; the V1 signature is retained only as a compatibility bridge. */
export type MajikUniversalIDV2JSON = Omit<
  MajikUniversalIDJSON,
  "signature" | "signing_key_set"
> & {
  protocol_version: 2;
  /** Legacy Signature V1 bridge used only to rebuild the internal compatibility projection. */
  compatibility_signature_v1: MajikIDSignature;
  /** Complete, authoritative V2 artifact, encoded as canonical Base64. */
  muid_v2: string;
};

/** Compact database projection for a V2 identity. It omits the complete key registry and encrypted private envelope. */
export interface MajikUniversalIDV2CompactJSON extends MajikUniversalIDCompactJSON {
  protocol_version: 2;
  /** Small legacy projection used only to reconstruct the V1 compatibility domain model. */
  compatibility_signature_v1: MajikIDSignature;
}

/** Split-persistence bundle pairing a compact V2 identity projection with its companion binary MUID artifact. */
export interface MajikUniversalIDV2Bundle {
  version: 2;
  compact: MajikUniversalIDV2CompactJSON;
  muid: Uint8Array | ArrayBuffer | Blob;
}

type LegacySignFileResult = Awaited<ReturnType<MajikUniversalIDV1["signFile"]>>;
type LegacyFileVerificationResult = Awaited<ReturnType<MajikUniversalIDV1["verifyFile"]>>;
type LegacyContentSignature = Awaited<ReturnType<MajikUniversalIDV1["signContent"]>>;

/** Signer-callback configuration for key rotation, including the V2 transcript signer required to create the replacement identity attestation. */
export interface RotateKeyWithSignerV2Options {
  reason: RotationReason;
  newAccountId: string;
  oldAccountId?: string;
  keySet?: MUIDSigningKeyJSON;
  /** Legacy co-signing callback retained for the V1 compatibility projection. */
  sign: (
    content: string,
    accountId: string,
    signingOptions: { contentType: string; timestamp: string },
  ) => Promise<import("@majikah/majik-signature").MajikSignatureJSON>;
  /** Required V2 signer callback; signs the canonical MUID V2 identity transcript. */
  signV2: (
    transcript: Uint8Array,
    accountId: string,
    signingOptions: { contentType: string; timestamp: string },
  ) => Promise<MajikSignatureV2JSON>;
}

function legacyKeySetToV2(input: MUIDSigningKeyJSON): MUIDV2SigningKeyJSON {
  return {
    version: 2,
    fingerprint: input.fingerprint,
    keysVersion: input.keysVersion,
    keys: input.keys.map((entry) => ({ ...entry })),
  };
}

function v2KeySetToLegacy(input: MUIDV2SigningKeyJSON): MUIDSigningKeyJSON {
  return {
    version: 1,
    fingerprint: input.fingerprint,
    keysVersion: input.keysVersion,
    keys: input.keys.map((entry) => ({ ...entry })),
  };
}

function requiredCoreKey(
  keys: ReadonlyMap<string, string>,
  id: string,
): string {
  const value = keys.get(id);
  if (!value) throw new TypeError("MUID V2 bundle is missing required core key: " + id);
  return value;
}

function assertOnlyFields(
  value: Record<string, unknown>,
  allowed: readonly string[],
  path: string,
): void {
  const permitted = new Set(allowed);
  for (const key of Object.keys(value)) {
    if (!permitted.has(key)) {
      throw new TypeError(path + " contains unsupported field: " + key);
    }
  }
}

const V2_FULL_JSON_FIELDS = [
  "identity_version",
  "id",
  "user_id",
  "account_id",
  "public_key",
  "signing_key",
  "user_ref",
  "metadata",
  "settings",
  "timestamp",
  "last_update",
  "hash",
  "username",
  "protocol_version",
  "compatibility_signature_v1",
  "muid_v2",
] as const;

const V2_COMPACT_JSON_FIELDS = [
  "compact_version",
  "identity_version",
  "id",
  "user_id",
  "username",
  "account_id",
  "public_key",
  "user_ref",
  "metadata",
  "settings",
  "timestamp",
  "last_update",
  "hash",
  "signing_key_metadata",
  "protocol_version",
  "compatibility_signature_v1",
] as const;

function isV2JSON(value: unknown): value is MajikUniversalIDV2JSON {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    (value as Record<string, unknown>).protocol_version === 2
  );
}

function decodeV2ArtifactBase64(value: unknown): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > Math.ceil((MAX_MUID_V2_FILE_BYTES * 4) / 3) + 4
  ) {
    throw new TypeError("muid_v2 exceeds the maximum supported Base64 artifact size");
  }
  const bytes = base64ToBytes(value);
  if (bytes.byteLength > MAX_MUID_V2_FILE_BYTES) {
    throw new TypeError("muid_v2 exceeds the maximum supported artifact size");
  }
  if (bytesToBase64(bytes) !== value) {
    throw new TypeError("muid_v2 must use canonical padded Base64");
  }
  return bytes;
}

function expectedSignerFromArtifact(
  artifact: MajikUniversalIDMUIDV2,
): ExpectedSignerV2 {
  const document = artifact.toJSON();
  return {
    signerId: document.signingKey.fingerprint as ExpectedSignerV2["signerId"],
    keys: document.signature.keys,
  };
}

function assertArtifactMatchesLegacy(
  artifact: MajikUniversalIDMUIDV2,
  legacy: MajikUniversalIDV1,
): void {
  const document = artifact.toJSON();
  const data = legacy.toJSON();
  if (
    document.id !== data.id ||
    document.userId !== data.user_id ||
    document.accountId !== data.account_id ||
    document.username !== data.username ||
    document.createdAt !== data.timestamp
  ) {
    throw new Error("MUID V2 identity claims do not match the domain identity record");
  }

  if (data.identity_version !== 2 || !data.signing_key_set) {
    throw new Error("MUID V2 domain integration requires the version-2 identity hash profile");
  }
  const expectedKeys = legacyKeySetToV2(data.signing_key_set);
  const actualKeys = document.signingKey;
  if (
    expectedKeys.fingerprint !== actualKeys.fingerprint ||
    expectedKeys.keysVersion !== actualKeys.keysVersion ||
    JSON.stringify([...expectedKeys.keys].sort((a, b) => a.id.localeCompare(b.id))) !==
      JSON.stringify([...actualKeys.keys].sort((a, b) => a.id.localeCompare(b.id)))
  ) {
    throw new Error("MUID V2 artifact key registry does not match the domain identity key set");
  }

  const legacyEnvelope = data.metadata.private.envelope;
  const v2Envelope = document.privateInfo;
  if (
    computeMUIDPrivateInfoHash(legacyEnvelope as never) !==
    computeMUIDPrivateInfoHash(v2Envelope as never)
  ) {
    throw new Error("MUID V2 encrypted private-info does not match the domain record");
  }
}

/**
 * A protocol-aware identity facade. V2-created identities persist their
 * authoritative Signature V2 attestation in the binary artifact. The
 * underlying V1 domain model is retained only for its existing business-state
 * lifecycle and a compact compatibility signature used for safe rehydration.
 */
export class MajikUniversalIDV2 {
  #legacy: MajikUniversalIDV1;
  #artifact?: MajikUniversalIDMUIDV2;
  #attestationVerified: boolean;

  private constructor(
    legacy: MajikUniversalIDV1,
    artifact?: MajikUniversalIDMUIDV2,
    attestationVerified = false,
  ) {
    this.#legacy = legacy;
    this.#artifact = artifact;
    this.#attestationVerified = artifact ? attestationVerified : false;
  }

  static #proxy(
    legacy: MajikUniversalIDV1,
    artifact?: MajikUniversalIDMUIDV2,
    verified = false,
  ): MajikUniversalIDV2 {
    const target = new MajikUniversalIDV2(legacy, artifact, verified);
    let proxy: MajikUniversalIDV2;
    proxy = new Proxy(target, {
      get(current, property) {
        if (typeof property === "string" && property.startsWith("_")) {
          return undefined;
        }
        if (Reflect.has(current, property)) {
          const value = Reflect.get(current, property, current);
          return typeof value === "function" ? value.bind(current) : value;
        }
        const value = Reflect.get(legacy, property, legacy);
        if (typeof value !== "function") return value;
        return (...args: unknown[]) => {
          const result = Reflect.apply(value, legacy, args);
          if ((result as unknown) === legacy) return proxy;
          if (
            result &&
            typeof result === "object" &&
            "then" in result &&
            typeof (result as PromiseLike<unknown>).then === "function"
          ) {
            return Promise.resolve(result).then((resolved) =>
              (resolved as unknown) === legacy ? proxy : resolved,
            );
          }
          return result;
        };
      },
      set(current, property, value) {
        if (property === "username" && current.#artifact) {
          throw new Error(
            "A V2 username change must be signed; use updateUsername(username, key).",
          );
        }
        if (Reflect.has(current, property)) {
          return Reflect.set(current, property, value, current);
        }
        return Reflect.set(legacy, property, value, legacy);
      },
    });
    return proxy;
  }

  static async #wrapLegacy(
    legacy: MajikUniversalIDV1,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalIDV2> {
    const facade = MajikUniversalIDV2.#proxy(legacy);
    if (options?.migrateToV2) {
      if (!options.key) {
        throw new TypeError(
          "MUID V1 to V2 migration requires options.key with the matching unlocked MajikKey",
        );
      }
      await facade.migrateToV2(options.key);
    }
    return facade;
  }

  /**
   * Creates a new MUID V2 identity and verifies its initial Signature V2 attestation before returning it.
 * @param user - The authenticated MajikUser whose identity is being created.
 * @param key - The unlocked MajikKey that will own and attest the identity.
 * @param options - Identity, signature-algorithm, and hash-profile options.
 * @returns A new protocol V2 identity facade.
 * @throws If the key is locked, does not match the identity, or attestation validation fails.
   */
  static async create(
    user: MajikUser,
    key: MajikKey,
    options: CreateUniversalIDV2Options,
  ): Promise<MajikUniversalIDV2> {
    resolveMUIDSignatureAlgorithms(options);
    const legacy = await MajikUniversalIDV1.create(user, key, options);
    const artifact = await MajikUniversalIDV2.#createArtifact(
      legacy,
      key,
      options,
    );
    return MajikUniversalIDV2.#proxy(legacy, artifact, true);
  }

  static async #createArtifact(
    legacy: MajikUniversalIDV1,
    key: MajikKey,
    options: Pick<CreateUniversalIDV2Options, "signatureProfile" | "signatureAlgorithms" | "hashAlgorithm"> = {},
  ): Promise<MajikUniversalIDMUIDV2> {
    if (key.isLocked) {
      throw new Error("MajikKey must be unlocked to create a MUID V2 attestation");
    }
    if (key.fingerprint !== legacy.signingKey.fingerprint) {
      throw new Error("V2 identity attestation key does not match the bound identity key");
    }

    const data = legacy.toJSON();
    if (data.identity_version !== 2 || !data.signing_key_set) {
      throw new Error("V2 domain identities require the namespaced identity hash profile");
    }
    const signingKey = legacyKeySetToV2(data.signing_key_set);
    const claims = {
      id: data.id,
      userId: data.user_id,
      accountId: data.account_id,
      username: data.username,
      createdAt: data.timestamp,
    };
    const privateInfo = data.metadata.private.envelope as
      | MUIDPrivateInfoEnvelopeJSON
      | undefined;
    const transcript = buildMUIDV2IdentityTranscript({
      ...claims,
      signingKey,
      ...(privateInfo !== undefined ? { privateInfo } : {}),
    });
    const algorithms = resolveMUIDSignatureAlgorithms(options);
    const missingAlgorithms = algorithms.filter((algorithm) => !key.hasKey(algorithm));
    if (missingAlgorithms.length > 0) {
      throw new Error(
        "MajikKey is missing the signature-profile key(s): " + missingAlgorithms.join(", "),
      );
    }
    const signature = await MajikSignature.v2.sign(transcript, key, {
      algorithms,
      ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
      contentType: "application/majikid",
      timestamp: data.timestamp,
    });

    const artifact = MajikUniversalIDMUIDV2.fromDocument({
      version: 2,
      ...claims,
      signingKey,
      signature: signature.toJSON(),
      ...(privateInfo !== undefined ? { privateInfo } : {}),
    });
    const verification = await artifact.verifyIdentityAttestation();
    if (!verification.valid) {
      throw new Error(
        "New MUID V2 identity attestation failed self-verification" +
          (verification.reason ? ": " + verification.reason : ""),
      );
    }
    assertArtifactMatchesLegacy(artifact, legacy);
    return artifact;
  }

  static async #createArtifactWithSigner(
    legacy: MajikUniversalIDV1,
    accountId: string,
    sign: RotateKeyWithSignerV2Options["signV2"],
    timestamp: string,
  ): Promise<MajikUniversalIDMUIDV2> {
    const data = legacy.toJSON();
    if (data.identity_version !== 2 || !data.signing_key_set) {
      throw new Error("V2 domain identities require the namespaced identity hash profile");
    }
    const signingKey = legacyKeySetToV2(data.signing_key_set);
    const claims = {
      id: data.id,
      userId: data.user_id,
      accountId: data.account_id,
      username: data.username,
      createdAt: data.timestamp,
    };
    const privateInfo = data.metadata.private.envelope as
      | import("../v1/muid/types.js").MUIDPrivateInfoEnvelopeJSON
      | undefined;
    const transcript = buildMUIDV2IdentityTranscript({
      ...claims,
      signingKey,
      ...(privateInfo !== undefined ? { privateInfo } : {}),
    });
    const signature = await sign(transcript, accountId, {
      contentType: "application/majikid",
      timestamp,
    });
    const artifact = MajikUniversalIDMUIDV2.fromDocument({
      version: 2,
      ...claims,
      signingKey,
      signature,
      ...(privateInfo !== undefined ? { privateInfo } : {}),
    });
    const verification = await artifact.verifyIdentityAttestation();
    if (!verification.valid) {
      throw new Error(
        "Replacement signer produced an invalid MUID V2 attestation" +
          (verification.reason ? ": " + verification.reason : ""),
      );
    }
    assertArtifactMatchesLegacy(artifact, legacy);
    return artifact;
  }

  static async #upgradeLegacyIdentityHash(
    legacy: MajikUniversalIDV1,
    key: MajikKey,
  ): Promise<MajikUniversalIDV1> {
    if (key.isLocked) {
      throw new Error("The bound MajikKey must be unlocked to migrate a MUID V1 identity");
    }
    if (key.fingerprint !== legacy.signingKey.fingerprint) {
      throw new Error("MUID V1 migration key does not match the identity's signer fingerprint");
    }

    if (legacy.identityVersion === 2) {
      return legacy;
    }
    if (legacy.identityVersion !== 1) {
      throw new TypeError("Unsupported legacy identity hash version");
    }

    const data = legacy.toJSON();
    // Recover the complete namespaced registry from the validated V1 artifact.
    // The historical V1 identity hash itself did not commit to this key set.
    const signingKeySet = legacy.toMUID().toJSON().signing_key;
    if (signingKeySet.fingerprint !== key.fingerprint) {
      throw new Error("MUID V1 artifact signer does not match the supplied migration key");
    }

    const privateInfo = data.metadata.private.envelope as
      | import("../v1/muid/types.js").MUIDPrivateInfoJSON
      | undefined;
    const hash = computeMUIDIdentityHashV2(
      data.id,
      data.user_id,
      data.timestamp,
      signingKeySet,
      privateInfo,
    );
    const canonicalPayload = JSON.stringify({
      id: data.id,
      user_id: data.user_id,
      timestamp: data.timestamp,
      hash,
    });
    const signed = await MajikSignature.v1.sign(canonicalPayload, key, {
      contentType: "application/majikid",
      timestamp: data.timestamp,
    });
    const signatureJSON: MajikSignatureJSON = signed.toJSON();

    const compatibilitySignature: MajikIDSignature = {
      algorithm: SignatureAlgorithm.HYBRID_ED25519_ML_DSA_87,
      signer_fingerprint: signatureJSON.signerId,
      signer_ed_public_key: signatureJSON.signerEdPublicKey,
      signer_ml_dsa_public_key: signatureJSON.signerMlDsaPublicKey,
      content_hash: signatureJSON.contentHash,
      ed_signature: signatureJSON.edSignature,
      ml_dsa_signature: signatureJSON.mlDsaSignature,
      signed_fields: ["id", "user_id", "timestamp", "hash"],
      signed_at: signatureJSON.timestamp,
      serialized_envelope: objectToBase64(signatureJSON),
    };

    const upgraded = await MajikUniversalIDV1.fromJSON(
      {
        ...data,
        identity_version: 2,
        signing_key_set: {
          version: 1,
          fingerprint: signingKeySet.fingerprint,
          keysVersion: signingKeySet.keysVersion,
          keys: signingKeySet.keys.map((entry) => ({ ...entry })),
        },
        hash,
        signature: compatibilitySignature,
      },
      { key },
    );
    if (!upgraded.verifyIdentityAttestation()) {
      throw new Error("Reissued MUID V1 compatibility attestation failed verification");
    }
    return upgraded;
  }

  async #cloneLegacy(key?: MajikKey): Promise<MajikUniversalIDV1> {
    return MajikUniversalIDV1.fromJSON(
      this.#legacy.toJSON(),
      key ? { key } : undefined,
    );
  }

  #replaceState(
    legacy: MajikUniversalIDV1,
    artifact: MajikUniversalIDMUIDV2,
  ): void {
    this.#legacy = legacy;
    this.#artifact = artifact;
    this.#attestationVerified = true;
  }

  /** Preserve the signed identity profile when the identity is re-attested. */
  #activeSignatureAlgorithms(): readonly KeyId[] | undefined {
    return this.#artifact?.toJSON().signature.signatures.map(
      (entry) => entry.alg as KeyId,
    );
  }

  /**
   * Reissue a loaded historical V1 identity as a fully verified V2 identity.
   *
   * Historical V1 hash profiles are upgraded and re-signed for the compatibility
   * projection before a separate Signature V2 attestation is created. State is
   * replaced only after both verification steps succeed. The supplied key must
   * be unlocked and match the existing signer fingerprint.
   *
   * @param key - The unlocked MajikKey bound to this historical identity.
   * @returns This facade, now backed by an authoritative V2 artifact.
   * @throws If the key is locked, does not match the original signer, or either
   *         compatibility or V2 attestation verification fails.
   */
  async migrateToV2(key: MajikKey): Promise<this> {
    if (this.#artifact) return this;
    const migratedLegacy = await MajikUniversalIDV2.#upgradeLegacyIdentityHash(
      this.#legacy,
      key,
    );
    const artifact = await MajikUniversalIDV2.#createArtifact(
      migratedLegacy,
      key,
    );
    this.#replaceState(migratedLegacy, artifact);
    return this;
  }

  /** Protocol generation: V1 for historical records, V2 for new identities. */
  get protocolVersion(): 1 | 2 {
    return this.#artifact ? 2 : 1;
  }

  /**
   * Returns the authoritative V2 binary artifact, or `undefined` while the facade represents a historical V1 identity.
   */
  get protocolArtifact(): MajikUniversalIDMUIDV2 | undefined {
    return this.#artifact;
  }

  /**
   * Returns the stable MUID identity identifier.
   */
  get id(): string { return this.#legacy.id; }
  /**
   * Returns the MajikUser identifier bound to this identity.
   */
  get userId(): string { return this.#legacy.userId; }
  /**
   * Returns the username included in the identity's signed claims.
   */
  get username(): string | null { return this.#legacy.username; }
  /**
   * Returns the username included in the identity's signed claims.
   */
  set username(value: string | null) {
    if (this.#artifact) {
      throw new Error("A V2 username change must be signed; use updateUsername(username, key).");
    }
    this.#legacy.username = value;
  }
  /**
   * Returns the tenant or account scope bound to this identity.
   */
  get accountId(): string { return this.#legacy.accountId; }
  /**
   * Returns the Base64 X25519 public key retained for V1 compatibility.
   */
  get publicKey(): string { return this.#legacy.publicKey; }
  /**
   * Returns the historical identity hash profile version; use `protocolVersion` for the MUID protocol generation.
   */
  get identityVersion(): 1 | 2 { return this.#legacy.identityVersion; }
  /** V2 namespaced key registry; independent from the historical identity hash version. */
  get signingKeySet(): Readonly<MUIDV2SigningKeyJSON> | undefined {
    const document = this.#artifact?.toJSON();
    if (document) {
      return {
        ...document.signingKey,
        keys: document.signingKey.keys.map((entry) => ({ ...entry })),
      };
    }
    const legacy = this.#legacy.signingKeySet;
    return legacy ? legacyKeySetToV2(legacy) : undefined;
  }
  /** Original V1 key-set projection used by the compatibility domain model. */
  get legacySigningKeySet() { return this.#legacy.signingKeySet; }
  /**
   * Returns the compatibility Majik Key public bundle.
   */
  get signingKey() { return this.#legacy.signingKey; }
  /**
   * Returns the current compatibility identity hash.
   */
  get hash(): string { return this.#legacy.hash; }
  /**
   * Returns the canonical identity creation timestamp.
   */
  get timestamp(): string { return this.#legacy.timestamp; }
  /**
   * Returns the most recent compatibility-domain update timestamp.
   */
  get lastUpdate(): string { return this.#legacy.lastUpdate; }
  /**
   * Returns the identity's derived verification tier.
   */
  get tier() { return this.#legacy.tier; }
  /**
   * Returns the identity's current verification status.
   */
  get status() { return this.#legacy.status; }
  /**
   * Indicates whether the identity has passed its required verification stages.
   */
  get isVerified() { return this.#legacy.isVerified; }
  /**
   * Indicates whether the identity is currently considered trusted by its verification state.
   */
  get isTrusted() { return this.#legacy.isTrusted; }
  /**
   * Returns the verification timestamp, when the identity has been verified.
   */
  get verifiedAt() { return this.#legacy.verifiedAt; }
  /**
   * Indicates whether the identity currently permits signed mutations.
   */
  get isMutable() { return this.#legacy.isMutable; }
  /**
   * Indicates whether the post-verification mutation lock is active.
   */
  get isVerificationLocked() { return this.#legacy.isVerificationLocked; }
  /**
   * Returns the remaining duration of the verification lock in days.
   */
  get verificationLockDaysRemaining() { return this.#legacy.verificationLockDaysRemaining; }
  /**
   * Indicates whether the compatibility domain model currently restricts the identity.
   */
  get isRestricted() { return this.#legacy.isRestricted; }
  /**
   * Returns a summarized view of the identity's verification state.
   */
  get verificationSummary() { return this.#legacy.verificationSummary; }
  /**
   * Returns the legacy Base64 key projection retained for compatibility.
   */
  get mlKey() { return this.#legacy.mlKey; }
  /**
   * Returns the associated MajikUser reference.
   */
  get userRef() { return this.#legacy.userRef; }
  /**
   * Returns the identity's settings.
   */
  get settings() { return this.#legacy.settings; }
  /**
   * Returns the identity's profile and verification metadata.
   */
  get metadata() { return this.#legacy.metadata; }
  /**
   * Indicates whether encrypted private information has been decrypted into this instance.
   */
  get isPrivateDecrypted() { return this.#legacy.isPrivateDecrypted; }
  /**
   * Returns decrypted private information; throws while the private profile remains locked.
   */
  get privateInfo() { return this.#legacy.privateInfo; }

  /**
   * Returns detached raw public-key bytes from the identity's namespaced key registry.
   */
  getPublicKeys(): MUIDV2PublicKey[] | MUIDPublicKey[] {
    return this.#artifact ? this.#artifact.getPublicKeys() : this.#legacy.getPublicKeys();
  }

  /**
   * Returns the raw public-key bytes for a namespace, if that key is registered.
   */
  getPublicKey(namespace: KeyId): Uint8Array | undefined {
    return this.#artifact
      ? this.#artifact.getPublicKey(namespace)
      : this.#legacy.getPublicKey(namespace);
  }

  /** The embedded V2 attestation is verified before an instance is returned. */
  verifyIdentityAttestation(): boolean {
    return this.#artifact ? this.#attestationVerified : this.#legacy.verifyIdentityAttestation();
  }

  /**
   * Cryptographically verifies the V2 identity attestation against the signer keys embedded in its artifact.
   */
  async verifyIdentityAttestationAsync(): Promise<VerificationResultV2 | boolean> {
    return this.#artifact
      ? (await this.#artifact.verifyIdentityAttestation())
      : this.#legacy.verifyIdentityAttestation();
  }

  /**
   * Validates the domain model and its currently loaded protocol representation.
   */
  validate(): UniversalIDValidationResult {
    const result = this.#legacy.validate();
    if (this.#artifact && !this.#attestationVerified) {
      return {
        ...result,
        is_valid: false,
        errors: [...result.errors, "MUID V2 identity attestation has not been verified"],
      };
    }
    return result;
  }

  /**
   * Serializes the identity using the full compatibility JSON shape; V2 identities include the authoritative `muid_v2` artifact.
   */
  toJSON(): MajikUniversalIDV2JSON | MajikUniversalIDJSON {
    if (!this.#artifact) return this.#legacy.toJSON();

    const legacy = this.#legacy.toJSON();
    const {
      signing_key_set: _signingKeySet,
      signature: legacySignature,
      ...compatibility
    } = legacy;
    return {
      ...compatibility,
      // The V2 artifact is the authoritative carrier for the namespaced key
      // set, encrypted envelope, and Signature V2 attestation. Do not duplicate
      // those potentially large values in the compatibility JSON projection.
      metadata: {
        ...legacy.metadata,
        private: { encrypted: true },
      },
      protocol_version: 2,
      compatibility_signature_v1: legacySignature,
      muid_v2: bytesToBase64(this.#artifact.toBytes()),
    };
  }

  /**
   * Serializes the full JSON representation as Base64.
   */
  toBase64(): string {
    return this.#artifact
      ? objectToBase64(this.toJSON())
      : this.#legacy.toBase64();
  }

  /**
   * Returns the serialized JSON representation as a string.
   */
  toString(): string {
    return this.toBase64();
  }

  /**
   * Creates the compact database projection without duplicating the full key registry or encrypted envelope.
   */
  toCompact(): MajikUniversalIDV2CompactJSON | MajikUniversalIDCompactJSON {
    const compact = this.#legacy.toCompact();
    if (!this.#artifact) return compact;
    return {
      ...compact,
      protocol_version: 2,
      compatibility_signature_v1: this.#legacy.toJSON().signature,
    };
  }

  /**
   * Returns the version-appropriate binary artifact object for this identity.
   */
  toMUID(): MajikUniversalIDMUIDV2 | ReturnType<MajikUniversalIDV1["toMUID"]> {
    if (!this.#artifact) return this.#legacy.toMUID();
    return this.#artifact;
  }

  /**
   * Encodes the version-appropriate MUID artifact as bytes.
   */
  toMUIDBytes(): Uint8Array {
    return this.#artifact
      ? this.#artifact.toBytes()
      : this.#legacy.toMUIDBytes();
  }

  /**
   * Creates a split-persistence bundle containing the compact projection and companion artifact.
   */
  toBundle(): MajikUniversalIDV2Bundle | MajikUniversalIDBundle {
    if (!this.#artifact) return this.#legacy.toBundle();
    return {
      version: 2,
      compact: this.toCompact() as MajikUniversalIDV2CompactJSON,
      muid: this.#artifact.toBytes(),
    };
  }

  /**
   * Reconstructs a V1 or V2 identity from untrusted full JSON, validating its protocol-specific signatures and fields.
 * @param input - Untrusted serialized identity JSON.
 * @param options - Optional decryption and explicit V1-to-V2 migration settings.
 * @returns The reconstructed version-aware identity facade.
   */
  static async fromJSON(
    input: MajikUniversalIDV2JSON | MajikUniversalIDJSON | string,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalIDV2> {
    let raw: unknown = input;
    if (typeof input === "string") {
      assertSafeJSONString(input, "MajikUniversalID JSON");
      try {
        raw = JSON.parse(input);
      } catch (error) {
        throw new TypeError("MajikUniversalID JSON is malformed", { cause: error });
      }
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new TypeError("MajikUniversalID JSON must be an object");
    }
    assertSafeJSONInput(raw, "MajikUniversalID JSON");

    if (!isV2JSON(raw)) {
      const legacy = await MajikUniversalIDV1.fromJSON(
        raw as unknown as MajikUniversalIDJSON,
        options,
      );
      return MajikUniversalIDV2.#wrapLegacy(legacy, options);
    }

    assertOnlyFields(
      raw as unknown as Record<string, unknown>,
      V2_FULL_JSON_FIELDS,
      "MajikUniversalID V2 JSON",
    );
    if (typeof raw.muid_v2 !== "string") {
      throw new TypeError("V2 identity JSON is missing its MUID V2 artifact");
    }
    if (Object.prototype.hasOwnProperty.call(raw, "signing_key_set")) {
      throw new TypeError("V2 full JSON must not duplicate signing_key_set outside the MUID artifact");
    }
    if (
      !raw.compatibility_signature_v1 ||
      typeof raw.compatibility_signature_v1 !== "object" ||
      Array.isArray(raw.compatibility_signature_v1)
    ) {
      throw new TypeError("V2 full JSON is missing its Signature V1 compatibility bridge");
    }
    if (Object.prototype.hasOwnProperty.call(raw, "signature")) {
      throw new TypeError("V2 full JSON must store the legacy bridge as compatibility_signature_v1");
    }
    if (
      !raw.metadata ||
      typeof raw.metadata !== "object" ||
      Array.isArray(raw.metadata) ||
      !raw.metadata.private ||
      typeof raw.metadata.private !== "object" ||
      raw.metadata.private.encrypted !== true ||
      Object.keys(raw.metadata.private).some((key) => key !== "encrypted")
    ) {
      throw new TypeError(
        "V2 full JSON must keep metadata.private to encrypted: true; the complete envelope belongs in muid_v2",
      );
    }

    const artifact = await MajikUniversalIDMUIDV2.from(
      decodeV2ArtifactBase64(raw.muid_v2),
    );
    const verification = await artifact.verifyIdentityAttestation();
    if (!verification.valid) {
      throw new Error(
        "MUID V2 identity attestation verification failed" +
          (verification.reason ? ": " + verification.reason : ""),
      );
    }

    const document = artifact.toJSON();
    const legacyInput = { ...raw } as Record<string, unknown>;
    delete legacyInput.protocol_version;
    delete legacyInput.compatibility_signature_v1;
    delete legacyInput.muid_v2;
    legacyInput.signature = raw.compatibility_signature_v1;
    legacyInput.identity_version = 2;
    legacyInput.signing_key_set = v2KeySetToLegacy(document.signingKey);
    const legacyMetadata = legacyInput.metadata as Record<string, unknown>;
    legacyInput.metadata = {
      ...legacyMetadata,
      private: {
        encrypted: true,
        ...(document.privateInfo !== undefined
          ? { envelope: document.privateInfo as unknown as MUIDPrivateInfoEnvelopeJSON }
          : {}),
      },
    };

    const legacy = await MajikUniversalIDV1.fromJSON(
      legacyInput as unknown as MajikUniversalIDJSON,
      options,
    );
    assertArtifactMatchesLegacy(artifact, legacy);
    return MajikUniversalIDV2.#proxy(legacy, artifact, true);
  }

  /**
   * Decodes and reconstructs an identity from canonical Base64-encoded JSON.
 * @param input - Canonical Base64-encoded full identity JSON.
 * @param options - Optional deserialization and migration settings.
 * @returns The reconstructed identity facade.
   */
  static async fromBase64(
    input: string,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalIDV2> {
    const value = decodeCanonicalBase64JSON(
      input,
      "MajikUniversalID Base64 JSON",
      MAX_MUID_JSON_BYTES,
    );
    return MajikUniversalIDV2.fromJSON(
      value as MajikUniversalIDJSON,
      options,
    );
  }

  /**
   * Reconstructs an identity from its compact projection and companion artifact, checking that their claims agree.
 * @param bundle - Compact projection and companion MUID artifact.
 * @param options - Optional legacy migration and key-loading options.
 * @returns The reconstructed and cross-validated identity facade.
   */
  static async fromBundle(
    bundle: MajikUniversalIDV2Bundle | MajikUniversalIDBundle,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalIDV2> {
    if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
      throw new TypeError("MajikUniversalID bundle must be an object");
    }
    const bundlePrototype = Object.getPrototypeOf(bundle);
    if (bundlePrototype !== Object.prototype && bundlePrototype !== null) {
      throw new TypeError("MajikUniversalID bundle must be a plain object");
    }
    const descriptors = Object.getOwnPropertyDescriptors(bundle);
    for (const key of Reflect.ownKeys(descriptors)) {
      if (
        typeof key !== "string" ||
        !["version", "compact", "muid"].includes(key)
      ) {
        throw new TypeError("MajikUniversalID bundle contains unsupported fields");
      }
      const descriptor = descriptors[key];
      if (!descriptor.enumerable || !("value" in descriptor)) {
        throw new TypeError("MajikUniversalID bundle fields must be enumerable data properties");
      }
    }
    const bundleVersion = descriptors.version?.value;
    const compactValue = descriptors.compact?.value;
    const muidValue = descriptors.muid?.value;
    if (bundleVersion === 1) {
      const legacy = await MajikUniversalIDV1.fromBundle(bundle as MajikUniversalIDBundle, options);
      return MajikUniversalIDV2.#wrapLegacy(legacy, options);
    }
    if (bundleVersion !== 2) {
      throw new TypeError("Unsupported MajikUniversalID bundle version");
    }
    assertSafeJSONInput(compactValue, "MajikUniversalID V2 compact projection");
    const compact = compactValue as MajikUniversalIDV2CompactJSON;
    if (!compact || typeof compact !== "object" || Array.isArray(compact)) {
      throw new TypeError("V2 compact identity projection must be an object");
    }
    assertOnlyFields(
      compact as unknown as Record<string, unknown>,
      V2_COMPACT_JSON_FIELDS,
      "MajikUniversalID V2 compact projection",
    );
    if (
      !compact ||
      compact.compact_version !== 1 ||
      compact.protocol_version !== 2 ||
      compact.identity_version !== 2 ||
      !compact.compatibility_signature_v1
    ) {
      throw new TypeError("V2 compact identity projection is malformed");
    }
    if (
      !compact.metadata?.private ||
      compact.metadata.private.encrypted !== true ||
      Object.keys(compact.metadata.private).some((key) => key !== "encrypted")
    ) {
      throw new TypeError("V2 compact metadata.private must contain only encrypted: true");
    }
    if (
      !(muidValue instanceof Uint8Array) &&
      !(muidValue instanceof ArrayBuffer) &&
      !(typeof Blob !== "undefined" && muidValue instanceof Blob)
    ) {
      throw new TypeError("V2 bundle muid must be Blob, Uint8Array or ArrayBuffer");
    }

    const artifact = await MajikUniversalIDMUIDV2.from(
      muidValue as Uint8Array | ArrayBuffer | Blob,
    );
    const document = artifact.toJSON();
    if (
      document.id !== compact.id ||
      document.userId !== compact.user_id ||
      document.accountId !== compact.account_id ||
      document.username !== compact.username ||
      document.createdAt !== compact.timestamp
    ) {
      throw new Error("MUID V2 artifact identity claims do not match the compact projection");
    }

    const keyMap = new Map(
      document.signingKey.keys.map((entry) => [entry.id, entry.publicKey]),
    );
    const signingKey: MajikKeyPublicBundle = {
      fingerprint: document.signingKey.fingerprint,
      x25519_public_key: requiredCoreKey(keyMap, KeyId.X25519) as MajikKeyPublicBundle["x25519_public_key"],
      ed_public_key: requiredCoreKey(keyMap, KeyId.ED25519) as MajikKeyPublicBundle["ed_public_key"],
      ml_kem_public_key: requiredCoreKey(keyMap, KeyId.ML_KEM_768) as MajikKeyPublicBundle["ml_kem_public_key"],
      ml_dsa_public_key: requiredCoreKey(keyMap, KeyId.ML_DSA_87) as MajikKeyPublicBundle["ml_dsa_public_key"],
      kdf_version: compact.signing_key_metadata.kdf_version,
      registered_at: compact.signing_key_metadata.registered_at,
    };
    const signingKeySet = v2KeySetToLegacy(document.signingKey);
    const metadata = {
      ...compact.metadata,
      private: {
        encrypted: true as const,
        ...(document.privateInfo !== undefined
          ? { envelope: document.privateInfo as unknown as MUIDPrivateInfoEnvelopeJSON }
          : {}),
      },
    };
    const full: MajikUniversalIDJSON = {
      identity_version: 2,
      signing_key_set: signingKeySet,
      id: compact.id,
      user_id: compact.user_id,
      username: compact.username,
      account_id: compact.account_id,
      public_key: compact.public_key,
      signing_key: signingKey,
      user_ref: compact.user_ref,
      metadata,
      signature: compact.compatibility_signature_v1,
      settings: compact.settings,
      timestamp: compact.timestamp,
      last_update: compact.last_update,
      hash: compact.hash,
    };

    const legacy = await MajikUniversalIDV1.fromJSON(full, options);
    assertArtifactMatchesLegacy(artifact, legacy);
    const verification = await artifact.verifyIdentityAttestation();
    if (!verification.valid) {
      throw new Error(
        "MUID V2 bundle attestation verification failed" +
          (verification.reason ? ": " + verification.reason : ""),
      );
    }
    return MajikUniversalIDV2.#proxy(legacy, artifact, true);
  }

  /**
   * Returns detached raw public-key bytes from the identity's namespaced key registry.
   */
  static async getPublicKeys(
    input: Blob | Uint8Array | ArrayBuffer,
  ): Promise<MUIDV2PublicKey[] | MUIDPublicKey[]> {
    const version = await MajikUniversalIDMUIDV2.getVersion(input);
    return version === 2
      ? MajikUniversalIDMUIDV2.getPublicKeys(input)
      : MajikUniversalIDV1.getPublicKeys(input);
  }

  /**
   * Returns the raw public-key bytes for a namespace, if that key is registered.
   */
  static async getPublicKey(
    input: Blob | Uint8Array | ArrayBuffer,
    namespace: KeyId,
  ): Promise<Uint8Array | undefined> {
    const version = await MajikUniversalIDMUIDV2.getVersion(input);
    return version === 2
      ? MajikUniversalIDMUIDV2.getPublicKey(input, namespace)
      : MajikUniversalIDV1.getPublicKey(input, namespace);
  }

  /** Produce a V2 Signature record for new content signatures. */
  async signContent(
    content: Uint8Array | string,
    key: MajikKey,
    options: SignOptionsV2 = {},
  ): Promise<MajikSignatureRecordV2 | LegacyContentSignature> {
    if (!this.#artifact) {
      return this.#legacy.signContent(content, key, options as never);
    }
    if (key.isLocked || key.fingerprint !== this.#artifact.toJSON().signingKey.fingerprint) {
      throw new Error("Signing key must be unlocked and match the active MUID identity");
    }
    const document = this.#artifact.toJSON();
    const registered = new Set(document.signingKey.keys.map((entry) => entry.id));
    const algorithms = options.algorithms ??
      document.signature.signatures.map((entry) => entry.alg);
    if (algorithms.length === 0 || algorithms.some((algorithm) => !registered.has(algorithm))) {
      throw new Error("Requested signature algorithms must be present in the MUID identity key registry");
    }
    return MajikSignature.v2.sign(content, key, {
      ...options,
      algorithms,
    });
  }

  /** Verify V2 content signatures against the artifact's bound signer keys. */
  async verifyContent(
    content: Uint8Array | string,
    signature:
      | MajikSignatureRecordV2
      | import("@majikah/majik-signature").MajikSignatureV2JSON
      | import("@majikah/majik-signature").MajikSignatureRecordV1
      | import("@majikah/majik-signature").MajikSignatureJSON
      | string,
    options: import("@majikah/majik-signature").VerifyOptionsV2 = {},
  ): Promise<ContentVerificationResult> {
    if (!this.#artifact) {
      return this.#legacy.verifyContent(
        content,
        signature as never,
      );
    }
    let signatureInput: unknown = signature;
    if (typeof signature === "string") {
      if (signature.length > 4 * 1024 * 1024) {
        throw new TypeError("V2 signature JSON exceeds the maximum supported size");
      }
      try {
        signatureInput = JSON.parse(signature);
      } catch (error) {
        throw new TypeError("V2 signature JSON is malformed", { cause: error });
      }
    }
    const parsed = signatureInput instanceof MajikSignatureRecordV2
      ? signatureInput
      : MajikSignatureRecordV2.fromJSON(signatureInput);
    const artifactDocument = this.#artifact.toJSON();
    const registry = new Map(
      artifactDocument.signingKey.keys.map((entry) => [entry.id, entry.publicKey]),
    );
    if (parsed.toJSON().signerId !== artifactDocument.signingKey.fingerprint) {
      throw new Error("Signature signer fingerprint does not match this MUID identity");
    }
    for (const entry of parsed.toJSON().keys) {
      if (registry.get(entry.id) !== entry.publicKey) {
        throw new Error("Signature key is not registered by this MUID identity: " + entry.id);
      }
    }
    const signer = {
      signerId: artifactDocument.signingKey.fingerprint as ExpectedSignerV2["signerId"],
      keys: parsed.toJSON().keys,
    };
    const result: VerificationResultV2 = await MajikSignatureRecordV2.verify(
      content,
      parsed,
      signer,
      options,
    );
    return {
      valid: result.valid,
      signer_fingerprint: result.signerId ?? this.#artifact.toJSON().signingKey.fingerprint,
      signer_registered: result.signerId === this.#artifact.toJSON().signingKey.fingerprint,
      content_hash: result.contentHash?.hash,
      signed_at: result.timestamp,
      content_type: result.contentType,
      trust_level: result.valid ? "active_at_signing" : undefined,
      reason: result.reason,
    };
  }

  /**
   * Verifies a text signature using the protocol-specific verification path.
   */
  async verifyText(
    text: string,
    signature:
      | MajikSignatureRecordV2
      | import("@majikah/majik-signature").MajikSignatureV2JSON
      | import("@majikah/majik-signature").MajikSignatureRecordV1
      | import("@majikah/majik-signature").MajikSignatureJSON
      | string,
    options: import("@majikah/majik-signature").VerifyOptionsV2 = {},
  ): Promise<ContentVerificationResult> {
    if (!this.#artifact) {
      return this.#legacy.verifyText(
        text,
        signature as import("@majikah/majik-signature").MajikSignatureJSON | string,
      );
    }
    return this.verifyContent(text, signature, options);
  }

  /**
   * Signs a file using the active identity's registered signing profile.
 * @param file - A supported file-like input.
 * @param key - The unlocked key bound to the identity.
 * @param options - Optional file-signing configuration.
 * @returns The signed file and signature metadata.
   */
  async signFile(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileV2Result | LegacySignFileResult> {
    if (!this.#artifact) {
      return this.#legacy.signFile(file as Blob, key, options as never);
    }
    if (key.isLocked || key.fingerprint !== this.#artifact.toJSON().signingKey.fingerprint) {
      throw new Error("Signing key must be unlocked and match the active MUID identity");
    }
    const identityAlgorithms = this.#artifact.toJSON().signature.signatures
      .map((entry) => entry.alg)
      .sort();
    const requestedAlgorithms = options.algorithms
      ? [...options.algorithms].sort()
      : identityAlgorithms;
    if (
      requestedAlgorithms.length !== identityAlgorithms.length ||
      requestedAlgorithms.some((algorithm, index) => algorithm !== identityAlgorithms[index])
    ) {
      throw new Error(
        "File signature algorithms must match the identity's signed V2 signer profile",
      );
    }
    return MajikSignature.v2.signFile(file, key, {
      ...options,
      algorithms: identityAlgorithms,
    });
  }

  /**
   * Verifies a signed file against the signer profile bound to this identity.
 * @param file - A signed file-like input.
 * @param options - Optional file-verification configuration.
 * @returns The protocol-appropriate file verification result.
   */
  async verifyFile(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2 | LegacyFileVerificationResult> {
    if (!this.#artifact) {
      return this.#legacy.verifyFile(file as Blob);
    }
    const { expectedSigners: _untrustedExpectedSigners, ...verificationOptions } = options;
    return MajikSignature.v2.verifyFile(file, {
      ...verificationOptions,
      expectedSigners: [expectedSignerFromArtifact(this.#artifact)],
    });
  }

  /** Public V2 signer descriptor for content and file verification. */
  buildExpectedSignerV2(): ExpectedSignerV2 {
    if (!this.#artifact) throw new Error("Historical V1 identities do not have a V2 signer descriptor");
    return expectedSignerFromArtifact(this.#artifact);
  }

  /**
   * Returns the verification stages that have passed.
   */
  getPassedVerifications(): DiditStage[] {
    return this.#legacy.getPassedVerifications();
  }

  /**
   * Checks whether a particular verification stage has passed.
   */
  isVerificationPassed(stage: DiditStage): boolean {
    return this.#legacy.isVerificationPassed(stage);
  }

  /**
   * Decrypts the encrypted private profile with the bound MajikKey and returns a structured result.
   */
  async decryptPrivate(key: MajikKey): Promise<DecryptPrivateResult> {
    return this.#legacy.decryptPrivate(key);
  }

  /**
   * Encrypts/shares the private profile for the configured recipient set.
   */
  async sharePrivate(options: SharePrivateOptions): Promise<string> {
    return this.#legacy.sharePrivate(options);
  }

  /**
   * Processes and validates a Didit webhook using the supplied payload, headers, and secret.
   */
  processWebhook(
    payload: DiditWebhookPayload,
    headers: DiditWebhookHeaders,
    secret: string,
  ): Promise<WebhookProcessResult> {
    return this.#legacy.processWebhook(payload, headers, secret);
  }

  /**
   * Applies a normalized Didit verification result to the compatibility domain state.
   */
  applyDiditResult(result: DiditMapperResult): this {
    this.#legacy.applyDiditResult(result);
    return this;
  }

  /**
   * Revokes the current verification state and records the supplied reason.
   */
  revokeVerification(reason: string): this {
    this.#legacy.revokeVerification(reason);
    return this;
  }

  /**
   * Moves the identity into a state that requires verification again.
   */
  requireReverification(reason?: string): this {
    this.#legacy.requireReverification(reason);
    return this;
  }

  /**
   * Synchronizes the identity's MajikUser reference from the supplied user object.
   */
  syncUserRef(user: MajikUser): this {
    this.#legacy.syncUserRef(user);
    return this;
  }

  /**
   * Updates the profile display name.
   */
  updateDisplayName(displayName: string): this {
    this.#legacy.updateDisplayName(displayName);
    return this;
  }

  /**
   * Applies a partial update to the identity's settings.
   */
  updateSettings(updates: Partial<MajikIDSettings>): this {
    this.#legacy.updateSettings(updates);
    return this;
  }

  /**
   * Records consent granted to a recipient for the supplied scopes and optional expiry.
   */
  grantConsent(grantedTo: string, scopes: string[], expiresAt?: string): this {
    this.#legacy.grantConsent(grantedTo, scopes, expiresAt);
    return this;
  }

  /**
   * Revokes a previously recorded consent entry.
   */
  revokeConsent(consentId: string): this {
    this.#legacy.revokeConsent(consentId);
    return this;
  }

  /**
   * Returns consent entries that are currently active.
   */
  getActiveConsents(): ConsentEntry[] {
    return this.#legacy.getActiveConsents();
  }

  /**
   * Builds the MajikEnvelope recipient descriptor for this identity.
   */
  buildMajikRecipient() {
    return this.#legacy.buildMajikRecipient();
  }

  /**
   * Builds the legacy expected-signer descriptor for V1-compatible verification.
   */
  buildExpectedSigner() {
    return this.#legacy.buildExpectedSigner();
  }

  /**
   * Returns the public-safe identity projection without decrypted private information.
   */
  toPublicView(): MajikIDPublicView {
    const legacyView = this.#legacy.toPublicView();
    if (!this.#artifact) return legacyView;

    const signingKey = this.#artifact.toJSON().signingKey;
    return {
      ...legacyView,
      signing_key_set: {
        version: 2,
        fingerprint: signingKey.fingerprint,
        keysVersion: signingKey.keysVersion,
        keys: signingKey.keys.map((entry) => ({ ...entry })),
      },
    };
  }

  /**
   * Clears the username. For a V2 identity, pass the matching unlocked key so the change can be re-attested.
   */
  clearUsername(): this;
  /**
   * Clears the username. For a V2 identity, pass the matching unlocked key so the change can be re-attested.
   */
  clearUsername(key: MajikKey): Promise<this>;
  /**
   * Clears the username. For a V2 identity, pass the matching unlocked key so the change can be re-attested.
   */
  clearUsername(key?: MajikKey): this | Promise<this> {
    if (this.#artifact) {
      if (!key) {
        throw new Error("Clearing a V2 username requires the bound MajikKey; call clearUsername(key).");
      }
      return this.updateUsername(null, key);
    }
    this.#legacy.clearUsername();
    return this;
  }

  /**
   * Updates the username and atomically replaces the V2 artifact after signing and verifying the new identity transcript.
 * @param username - The new username, or `null` to clear it.
 * @param key - The unlocked identity key required to sign the updated transcript.
 * @returns This facade after the updated artifact has been verified.
   */
  async updateUsername(username: string | null, key: MajikKey): Promise<this> {
    if (!this.#artifact) throw new Error("Username updates on V1 identities use the V1 API");
    const next = await this.#cloneLegacy(key);
    next.username = username;
    const artifact = await MajikUniversalIDV2.#createArtifact(next, key, { signatureAlgorithms: this.#activeSignatureAlgorithms() });
    assertArtifactMatchesLegacy(artifact, next);
    this.#replaceState(next, artifact);
    return this;
  }

  /**
   * Adds a registered public-key namespace and re-attests the updated V2 key registry.
 * @param namespace - Registered Majik Key namespace to add or update.
 * @param key - The unlocked identity key used to re-attest the registry.
 * @param publicKey - Optional raw public-key bytes; omitted to use the key's registered value.
 * @returns This facade after the replacement artifact has been verified.
   */
  async addPublicKey(
    namespace: KeyId,
    key: MajikKey,
    publicKey?: Uint8Array,
  ): Promise<this> {
    if (!this.#artifact) throw new Error("Use the explicit V1 API for historical identities");
    const next = await this.#cloneLegacy(key);
    await next.addPublicKey(namespace, key, publicKey);
    const artifact = await MajikUniversalIDV2.#createArtifact(next, key, { signatureAlgorithms: this.#activeSignatureAlgorithms() });
    assertArtifactMatchesLegacy(artifact, next);
    this.#replaceState(next, artifact);
    return this;
  }

  /**
   * Replaces the public key for a registered namespace and re-attests the updated V2 key registry.
 * @param namespace - Registered Majik Key namespace to add or update.
 * @param key - The unlocked identity key used to re-attest the registry.
 * @param publicKey - Optional raw public-key bytes; omitted to use the key's registered value.
 * @returns This facade after the replacement artifact has been verified.
   */
  async updatePublicKey(
    namespace: KeyId,
    key: MajikKey,
    publicKey?: Uint8Array,
  ): Promise<this> {
    if (!this.#artifact) throw new Error("Use the explicit V1 API for historical identities");
    const next = await this.#cloneLegacy(key);
    await next.updatePublicKey(namespace, key, publicKey);
    const artifact = await MajikUniversalIDV2.#createArtifact(next, key, { signatureAlgorithms: this.#activeSignatureAlgorithms() });
    assertArtifactMatchesLegacy(artifact, next);
    this.#replaceState(next, artifact);
    return this;
  }

  /**
   * Removes an optional public-key namespace and re-attests the updated V2 key registry.
 * @param namespace - Optional registered namespace to remove.
 * @param key - The unlocked identity key used to re-attest the registry.
 * @returns This facade after the replacement artifact has been verified.
   */
  async removePublicKey(namespace: KeyId, key: MajikKey): Promise<this> {
    if (!this.#artifact) throw new Error("Use the explicit V1 API for historical identities");
    const next = await this.#cloneLegacy(key);
    await next.removePublicKey(namespace, key);
    const artifact = await MajikUniversalIDV2.#createArtifact(next, key, { signatureAlgorithms: this.#activeSignatureAlgorithms() });
    assertArtifactMatchesLegacy(artifact, next);
    this.#replaceState(next, artifact);
    return this;
  }

  /**
   * Rotates the identity to a replacement MajikKey and commits a newly verified V2 artifact.
 * @param user - The account user associated with the replacement key.
 * @param newKey - The unlocked replacement MajikKey.
 * @param options - Rotation reason and optional outgoing key.
 * @returns The newly created key-generation record and optional certificate.
   */
  async rotateKey(
    user: MajikUser,
    newKey: MajikKey,
    options: { reason: RotationReason; oldKey?: MajikKey },
  ): Promise<{
    newGeneration: Omit<KeyGenerationRecord, "id" | "muid_id">;
    rotationCertificate?: import("@majikah/majik-signature").MajikSignatureJSON;
  }> {
    if (!this.#artifact) throw new Error("Use the explicit V1 API for historical identities");
    const next = await this.#cloneLegacy();
    const result = await next.rotateKey(user, newKey, options);
    const artifact = await MajikUniversalIDV2.#createArtifact(next, newKey, { signatureAlgorithms: this.#activeSignatureAlgorithms() });
    assertArtifactMatchesLegacy(artifact, next);
    const signingKey = artifact.toJSON().signingKey;
    if (signingKey.fingerprint !== result.newGeneration.fingerprint) {
      throw new Error("Rotated MUID V2 key registry does not match the generation fingerprint");
    }
    this.#replaceState(next, artifact);
    return {
      ...result,
      newGeneration: {
        ...result.newGeneration,
        signing_key_set: {
          version: 2,
          fingerprint: signingKey.fingerprint,
          keysVersion: signingKey.keysVersion,
          keys: signingKey.keys.map((entry) => ({ ...entry })),
        },
      },
    };
  }

  /**
   * Rotates the identity using external signer callbacks while keeping replacement private-key material outside the JavaScript runtime.
 * @param user - The account user associated with the replacement key.
 * @param newKey - The replacement public-key bundle.
 * @param options - Rotation metadata, legacy co-signing callback, and required V2 signer callback.
 * @returns The new key-generation record and optional rotation certificate.
   */
  async rotateKeyWithSigner(
    user: MajikUser,
    newKey: Omit<MajikKeyPublicBundle, "registered_at">,
    options: RotateKeyWithSignerV2Options,
  ): Promise<{
    newGeneration: Omit<KeyGenerationRecord, "id" | "muid_id">;
    rotationCertificate?: import("@majikah/majik-signature").MajikSignatureJSON;
  }> {
    if (!this.#artifact) throw new Error("Use the explicit V1 API for historical identities");
    const next = await this.#cloneLegacy();
    const { signV2, ...legacyOptions } = options;
    const result = await next.rotateKeyWithSigner(user, newKey, legacyOptions);
    const artifact = await MajikUniversalIDV2.#createArtifactWithSigner(
      next,
      options.newAccountId,
      signV2,
      new Date().toISOString(),
    );
    const signingKey = artifact.toJSON().signingKey;
    if (signingKey.fingerprint !== result.newGeneration.fingerprint) {
      throw new Error("Rotated MUID V2 key registry does not match the generation fingerprint");
    }
    this.#replaceState(next, artifact);
    return {
      ...result,
      newGeneration: {
        ...result.newGeneration,
        signing_key_set: {
          version: 2,
          fingerprint: signingKey.fingerprint,
          keysVersion: signingKey.keysVersion,
          keys: signingKey.keys.map((entry) => ({ ...entry })),
        },
      },
    };
  }
}
