import type { MUIDFileLike, MUIDSigningKeyJSON } from "../protocol/v1/muid/types.js";
/**
 * src/core/types.ts
 *
 * Class-layer-only types for MajikUniversalID.
 * All schema/domain types live in ./schema and ./didit/schema.
 * External package types are imported directly from their packages.
 */

import { MajikKeyAddress, KeyId } from "@majikah/majik-key";
import type { DiditMapperResult } from "./didit/schema.js";
import { DiditStage, IDTier, SignatureVerificationOutcome } from "./enums.js";
import type {
  Base64,
  MajikKeyPublicBundle,
  MajikIDMetadata,
  ISODateTime,
  MajikIDSignature,
  MajikUserRef,
  MajikIDSettings,
  SHA3_512Hash,
  SignatureTrustLevel,
} from "./schema.js";

// ── External package surface (no re-declaration) ──────────────────────────────
export type { MajikKey } from "@majikah/majik-key";
export type {
  MajikSignatureJSON,
  MajikSignerPublicKeys,
  VerificationResult,
  SignOptions,
} from "@majikah/majik-signature";
export type { MajikUser } from "@thezelijah/majik-user";
export type { MajikEnvelopeV3JSON } from "@majikah/majik-envelope";

// ── Re-export DiditMapperResult for use in WebhookProcessResult ───────────────
export type { DiditMapperResult } from "./didit/schema.js";

// ─────────────────────────────────────────────
// FACTORY OPTIONS
// ─────────────────────────────────────────────

/**
 * Options required to create a MajikUniversalID, including account scope and optional locale or schema version.
 */
export interface CreateUniversalIDOptions {
  /** KEM used for newly written MJKMSG V1 private-info envelopes. Defaults to ML-KEM-768. */
  privateInfoKemKeyId?: KeyId;
  /** KEM used for new private-info envelopes; defaults to ML-KEM-768. */
  privateInfoKemKeyId?: KeyId;
  /** account_id of the Majikah tenant. Required. */
  account_id: string;
  /** Preferred locale e.g. "en-PH". Defaults to "en-PH". */
  locale?: string;
  /** Schema version override. Defaults to SCHEMA_VERSION constant. */
  schema_version?: string;

  username?: string;
}

// ─────────────────────────────────────────────
// VERIFICATION RESULTS
// ─────────────────────────────────────────────

/**
 * Result of verifying content against the identity's current or historical signing keys.
 */
export interface ContentVerificationResult {
  valid: boolean;
  signer_fingerprint: string;
  /** Whether the signer fingerprint matches the bound MajikKey */
  signer_registered: boolean;
  content_hash?: string;
  signed_at?: string;
  content_type?: string;
  reason?: string;
  trust_level?: SignatureTrustLevel;
}

/**
 * File-verification result, including the content-verification outcome and format handler.
 */
export interface FileVerificationResult extends ContentVerificationResult {
  /** Which embed handler processed the file (e.g. "PDF", "WAV") */
  handler?: string;
}

// ─────────────────────────────────────────────
// WEBHOOK PROCESSING
// ─────────────────────────────────────────────

/**
 * Result returned by the optional verification webhook-mapping adapter. Production webhook authentication and authoritative decision retrieval are handled by the server integration.
 */
export interface WebhookProcessResult {
  success: boolean;
  session_id: string;
  session_status: string;
  previous_tier: IDTier;
  new_tier: IDTier;
  tier_changed: boolean;
  all_stages_passed: boolean;
  updated_stages: DiditStage[];
  /**
   * Actions the caller should perform on the linked MajikUser.
   * e.g. ["verifyPhone", "verifyIdentity"]
   */
  user_sync_actions: UserSyncAction[];
  /** Extracted personal data ready to merge into PrivatePersonalInfo */
  extracted_personal_data?: DiditMapperResult["extracted_personal_data"];
}

/** Actions the caller should perform on the linked MajikUser after a webhook */
export type UserSyncAction =
  | "verifyEmail"
  | "unverifyEmail"
  | "verifyPhone"
  | "unverifyPhone"
  | "verifyIdentity"
  | "unverifyIdentity"
  | "restrict";

// ─────────────────────────────────────────────
// AUDIT / VALIDATION
// ─────────────────────────────────────────────

/**
 * Audit entry describing a signature operation, its content metadata, signer, and outcome.
 */
export interface SignatureAuditEntry {
  verification_id: string;
  signature_record_id: string;
  verified_with_fingerprint: string;
  outcome: SignatureVerificationOutcome;
  both_algorithms_passed: boolean;
  ed25519_passed: boolean;
  ml_dsa_passed: boolean;
  content_hash_matched: boolean;
  verified_at: string;
  verifier_ip?: string;
  context?: string;
}

/**
 * Detailed result of validating an in-memory identity, including validity, errors, and warnings.
 */
export interface UniversalIDValidationResult {
  is_valid: boolean;
  errors: string[];
  warnings: string[];
}

// ─────────────────────────────────────────────
// SERIALIZATION
// ─────────────────────────────────────────────

/**
 * Serialized form of MajikUniversalID.
 * Alias of MajikID for clarity at the class boundary.
 */
export interface MajikUniversalIDJSON {
  /** Missing means a legacy v1 identity. */
  identity_version?: 1 | 2;
  /** Versioned, namespaced public key set committed by v2 identity hashes. */
  signing_key_set?: MUIDSigningKeyJSON;
  id: string;
  user_id: string;
  account_id: string;
  /**
   * Primary X25519 public key, base64 — 32 bytes.
   * Fingerprint (SHA-256 of this key) = signerId in MajikSignature envelopes.
   */
  public_key: MajikKeyAddress;
  /**
   * The single MajikKey bundle bound to this identity.
   * A MajikUniversalID is permanently bound to exactly one MajikKey.
   * To use a different key, create a new MajikUniversalID.
   */
  signing_key: MajikKeyPublicBundle;
  user_ref: MajikUserRef;
  metadata: MajikIDMetadata;
  signature: MajikIDSignature;
  settings: MajikIDSettings;
  timestamp: ISODateTime;
  last_update: ISODateTime;
  hash: SHA3_512Hash;
  username: string | null;
}

// ─────────────────────────────────────────────
// PRIVATE INFO ENCRYPTION
// ─────────────────────────────────────────────

/**
 * Compact persistence projection for a Majik Universal ID.
 *
 * Large cryptographic fields and the encrypted private-info envelope live in
 * the companion .muid artifact. This projection is intentionally incomplete
 * and must be reconstructed with MajikUniversalID.fromBundle(); it is not a
 * valid input to fromJSON().
 */
export interface MajikUniversalIDCompactJSON {
  compact_version: 1;
  identity_version: 1 | 2;
  id: string;
  user_id: string;
  username: string | null;
  account_id: string;
  public_key: MajikUniversalIDJSON["public_key"];
  user_ref: MajikUniversalIDJSON["user_ref"];
  metadata: Omit<MajikIDMetadata, "private"> & {
    private: { encrypted: true };
  };
  settings: MajikUniversalIDJSON["settings"];
  timestamp: ISODateTime;
  last_update: ISODateTime;
  hash: SHA3_512Hash;
  /** Non-cryptographic attributes needed to rebuild the legacy key projection. */
  signing_key_metadata: Pick<MajikKeyPublicBundle, "kdf_version" | "registered_at">;
}

/**
 * Split persistence bundle: compact identity JSON for the database and the
 * complete .muid binary artifact for object storage.
 */
export interface MajikUniversalIDBundle {
  version: 1;
  compact: MajikUniversalIDCompactJSON;
  muid: MUIDFileLike;
}

/**
 * Options for fromJSON() when a decryption key is provided.
 */
export interface FromJSONOptions {
  /**
   * An unlocked MajikKey to attempt decryption of private info.
   * If the key is locked, wrong, or decryption fails for any reason,
   * the error is silently swallowed — private info remains encrypted-only.
   * No exception is thrown.
   */
  key?: import("@majikah/majik-key").MajikKey;
  /**
   * Explicitly migrate a loaded V1 identity to protocol V2.
   *
   * Migration is never implicit: it requires the same unlocked MajikKey that
   * signed the V1 identity so the new V2 attestation can be issued and verified.
   */
  migrateToV2?: boolean;
}

/**
 * Result of a decryptPrivate() call.
 */
export interface DecryptPrivateResult {
  success: boolean;
  /**
   * The decrypted private info — only present when success === true.
   */
  data?: import("./schema.js").PrivatePersonalInfo;
  /**
   * Reason for failure — only present when success === false.
   * Errors are returned, not thrown, to allow graceful handling.
   */
  reason?: string;
}

/**
 * Options for sharePrivate().
 */
export interface SharePrivateOptions {
  /** Optional KEM override for MJKMSG V1 sharing; otherwise retain the envelope profile. */
  kemKeyId?: KeyId;
  /** Optional KEM override for shared private-info envelopes; defaults to the stored envelope profile. */
  kemKeyId?: KeyId;
  /**
   * The MajikKey instances of the recipients who should be able to decrypt.
   * Each key must have mlKemPublicKey present (does NOT need to be unlocked).
   * At least one recipient is required.
   */
  recipients: import("@majikah/majik-key").MajikKey[];
  /**
   * The currently unlocked bound MajikKey — needed to first decrypt the
   * private info so it can be re-encrypted for the recipients.
   */
  senderKey: import("@majikah/majik-key").MajikKey;
}
