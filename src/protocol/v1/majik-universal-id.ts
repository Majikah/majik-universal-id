/**
 * src/majik-universal-id.ts
 *
 * MajikUniversalID — Universal identity class for the Majikah ecosystem.
 *
 * This is a PURE DOMAIN MODEL class. It does NOT make any HTTP calls.
 * Didit API calls (session creation, token refresh, etc.) live in a
 * separate MajikDiditService package to keep this class clean and portable.
 *
 * Responsibilities:
 *   - Anchors a MajikUser to one MajikKey signing bundle (1:1:1 binding)
 *   - Stores and graduates Didit verification state across 5 stages
 *   - Writes new private info as MJKMSG V1 and reads historical MajikEnvelope V3
 *   - Verifies any content or file signed by the bound MajikKey
 *   - Maintains a full signature history with per-record audit logs
 *   - Enforces immutability: verified identities cannot be mutated until
 *     revokeVerification() is called (only after the 30-day lock expires)
 *   - Serializes to/from JSON and base64 for storage and transport
 *
 * PRIVATE INFO ENCRYPTION CONTRACT:
 *   - Private info is ALWAYS stored as EncryptedPrivateInfo (envelope + optional rehydrated)
 *   - toJSON() / toBase64() ALWAYS strip the `rehydrated` field — never persisted
 *   - _validateJSON() rejects any payload where metadata.private is not encrypted
 *   - Decryption has two entry points:
 *       1. fromJSON(json, { key }) — silent attempt on load, swallows all failures
 *       2. decryptPrivate(key)     — explicit call returning DecryptPrivateResult
 *   - Access decrypted data via the privateInfo getter (throws if not rehydrated)
 *   - Check isPrivateDecrypted before accessing privateInfo
 *   - sharePrivate() re-encrypts for other recipients and returns a scanner string
 *
 * Private constructor — always use MajikUniversalID.create() or
 * MajikUniversalID.fromJSON() / MajikUniversalID.fromBase64().
 */

import { MajikSignature, MajikSignatureRecordV1 } from "@majikah/majik-signature";
import { sha256 } from "@noble/hashes/sha2.js";
import type {
  MajikSignatureJSON,
  VerificationResult,
  SignOptions,
  ExpectedSigner,
} from "@majikah/majik-signature";
import { KeyId, getAlgorithm, type MajikKey } from "@majikah/majik-key";
import { base64ToUint8Array, type MajikUser } from "@thezelijah/majik-user";
import { computeMJKMSGV1KemPublicKeyFingerprint } from "@majikah/majik-envelope";
import type { MajikRecipient } from "@majikah/majik-envelope";
import {
  decryptPrivateInfo,
  encryptPrivateInfoV1,
  isMJKMSGV1PrivateInfo,
  parseMJKMSGV1PrivateInfo,
  sharePrivateInfoV1,
} from "../../core/private-info.js";

import {
  IDStatus,
  IDTier,
  DiditStage,
  SignatureAlgorithm,
  NotificationChannel,
  VisibilityScope,
} from "../../core/enums.js";

import type {
  MajikIDMetadata,
  MajikIDSignature,
  MajikIDSettings,
  MajikIDPublicView,
  MajikIDVerificationSummary,
  MajikKeyPublicBundle,
  MajikUserRef,
  PublicProfile,
  PrivatePersonalInfo,
  EncryptedPrivateInfo,
  PostalAddress,
  DiditVerification,
  ConsentEntry,
  ISODateTime,
  SHA3_512Hash,
  Base64,
  CountryCode,
  YYYYMMDD,
  MajikUniversalIDData,
  KeyGenerationRecord,
  RotationAuthorizedVia,
  RotationReason,
} from "../../core/schema.js";
import type { MUIDCompactSignatureJSON, MUIDFileLike, MUIDPrivateInfoJSON, MUIDPrivateInfoEnvelopeJSON, MUIDPublicKey, MUIDPublicKeyEntryJSON, MUIDSigningKeyJSON } from "./muid/types.js";
import { envelopeToCBOR, signingKeyToCBOR } from "./muid/cbor-wire.js";
import {
  MAX_MUID_IDENTITY_FIELD_CHARS,
  MAX_MUID_IDENTITY_SIGNATURE_BYTES,
  MUID_ED25519_PUBLIC_KEY_BYTES,
  MUID_ED25519_SIGNATURE_BYTES,
  MUID_FINGERPRINT_BYTES,
  MUID_ML_DSA_87_PUBLIC_KEY_BYTES,
  MUID_ML_DSA_87_SIGNATURE_BYTES,
  MUID_SHA256_BYTES,
  MUID_X25519_PUBLIC_KEY_BYTES,
  MUID_KEY_SET_VERSION,
  MAX_MUID_PUBLIC_KEY_BYTES,
} from "./muid/constants.js";
import {
  assertSafeJSONInput,
  assertSafeJSONString,
  decodeCanonicalBase64JSON,
} from "./muid/input.js";
import { MajikUniversalIDMUID } from "./majik-universal-id-muid.js";

import type {
  CreateUniversalIDOptions,
  ContentVerificationResult,
  FileVerificationResult,
  WebhookProcessResult,
  UserSyncAction,
  UniversalIDValidationResult,
  MajikUniversalIDJSON,
  MajikUniversalIDCompactJSON,
  MajikUniversalIDBundle,
  FromJSONOptions,
  DecryptPrivateResult,
  SharePrivateOptions,
} from "../../core/types.js";

import type {
  DiditWebhookPayload,
  DiditWebhookHeaders,
  DiditMapperResult,
} from "../../core/didit/schema.js";

import { diditMapper } from "../../core/didit/webhook.js";

import {
  MajikUniversalIDError,
  MajikUniversalIDValidationError,
  MajikUniversalIDDeserializationError,
  MajikUniversalIDKeyError,
  MajikUniversalIDKeyNotFoundError,
  MajikUniversalIDSigningError,
  MajikUniversalIDVerificationError,
  MajikUniversalIDWebhookPayloadError,
  MajikUniversalIDRestrictedError,
  MajikUniversalIDIntegrityError,
  MajikUniversalIDImmutableError,
  MajikUniversalIDVerificationLockedError,
  MajikUniversalIDPrivateInfoLockedError,
  MajikUniversalIDPrivateInfoEncryptionError,
  MajikUniversalIDPrivateInfoNotYetAvailableError,
} from "../../core/errors.js";

import {
  SCHEMA_VERSION,
  uuidv7,
  computeIDHash,
  computeMUIDIdentityHashV2,
  verifyIDHash,
  bytesToBase64,
  objectToBase64,
  base64ToObject,
  bundleToSignerKeys,
  normalizeGender,
  normalizeToE164,
  now,
  assertDefined,
  assertNonEmptyString,
  assertHasSigningKeys,
  isVerificationLocked,
  verificationLockDaysRemaining,
  computeBundleHash,
  bundleToSigningKeyMaterial,
  signatureToSigningKeyMaterial,
  base64ToBytes,
  normalizeISODateTime,
} from "../../core/utils.js";

// ─────────────────────────────────────────────
// MAJIK UNIVERSAL ID
// ─────────────────────────────────────────────

/**
 * Represents a Majik Universal ID bound to one account scope and a cryptographic Majik Key identity.
 *
 * The domain model owns identity integrity, hybrid attestation, encrypted private-information state, verification metadata, consent records, and key-generation history. Instances are created or reconstructed through the static factory methods.
 *
 * @remarks
 * A parsed `.muid` container is not itself a trusted identity. Use `fromBundle()` to reconstruct and verify a domain object from its compact record and binary artifact.
 */
export class MajikUniversalID {
  // ── Private fields (ES2022 private — inaccessible at runtime) ────────────

  readonly #id: string;
  readonly #user_id: string;

  #username: string | null;

  readonly #account_id: string;
  readonly #timestamp: ISODateTime;
  #hash: SHA3_512Hash;

  #public_key: Base64;
  #identity_version: 1 | 2;
  #signing_key_set?: MUIDSigningKeyJSON;
  // Legacy fixed-key projection retained for existing APIs and v1 consumers.
  #signing_key: MajikKeyPublicBundle;
  #user_ref: MajikUserRef;
  #metadata: MajikIDMetadata;
  #signature: MajikIDSignature;
  #settings: MajikIDSettings;
  #last_update: ISODateTime;

  // ── Private constructor ──────────────────────────────────────────────────

  private constructor(data: MajikUniversalIDData) {
    this.#id = data.id;
    this.#user_id = data.user_id;
    this.#username = data.username;
    this.#account_id = data.account_id;
    this.#public_key = data.public_key;
    this.#identity_version = data.identity_version ?? 1;
    this.#signing_key_set = data.signing_key_set
      ? {
          ...data.signing_key_set,
          keys: data.signing_key_set.keys.map((entry) => ({ ...entry })),
        }
      : undefined;
    this.#signing_key = { ...data.signing_key };
    this.#user_ref = { ...data.user_ref };
    this.#metadata = this._deepCopyMetadata(data.metadata);
    this.#signature = { ...data.signature };
    this.#settings = JSON.parse(JSON.stringify(data.settings));
    this.#timestamp = data.timestamp;
    this.#last_update = data.last_update;
    this.#hash = data.hash;
  }

  // ═══════════════════════════════════════════
  // GETTERS — Identity
  // ═══════════════════════════════════════════

/**
 * Unique identifier for this Majik Universal ID record.
 */
  get id(): string {
    return this.#id;
  }
/**
 * Identifier of the MajikUser account associated with this identity.
 */
  get userId(): string {
    return this.#user_id;
  }

/**
 * Current public username associated with this identity, or `null` when unset.
 */
  get username(): string | null {
    return this.#username;
  }

/**
 * Update the public username while the identity is mutable.
 *
 * @param value - New username, or `null` to clear it.
 * @throws {MajikUniversalIDImmutableError} If the identity is verified and immutable.
 */
  set username(value: string | null) {
    this.#username = value;
  }

/**
 * Tenant or account identifier that scopes this identity.
 */
  get accountId(): string {
    return this.#account_id;
  }
/**
 * Base64-encoded X25519 public key bound to this identity.
 */
  get publicKey(): Base64 {
    return this.#public_key;
  }

  /** Hash/signature generation profile; legacy records are version 1. */
  get identityVersion(): 1 | 2 {
    return this.#identity_version;
  }

  /** Defensive copy of the extensible namespaced key set used by v2 identities. */
  get signingKeySet(): Readonly<MUIDSigningKeyJSON> | undefined {
    if (!this.#signing_key_set) return undefined;
    return {
      ...this.#signing_key_set,
      keys: this.#signing_key_set.keys.map((entry) => ({ ...entry })),
    };
  }

  /**
   * Return all public keys committed to by this identity.
   *
   * Identity v2 returns the complete namespaced key set. Legacy v1 records
   * expose their four core keys through the compatibility projection.
   *
   * @returns Detached public-key entries containing raw key bytes.
   */
  getPublicKeys(): MUIDPublicKey[] {
    return this._getCanonicalSigningKeySet().keys.map((entry) => ({
      id: entry.id,
      publicKey: base64ToBytes(entry.publicKey),
    }));
  }

  /**
   * Resolve a public key committed to by this identity.
   *
   * @param namespace - Registered Majik Key identifier, such as KeyId.ED25519.
   * @returns A detached raw public key, or undefined when the namespace is absent.
   */
  getPublicKey(namespace: KeyId): Uint8Array | undefined {
    const entry = this._getCanonicalSigningKeySet().keys.find(
      (candidate) => candidate.id === namespace,
    );
    return entry ? base64ToBytes(entry.publicKey) : undefined;
  }

  /**
   * Extract public keys from a MUID artifact without authenticating its identity.
   *
   * Use fromBundle() to reconstruct and verify the complete identity before
   * treating the extracted values as trusted identity keys.
   *
   * @param input - Complete MUID file or binary buffer.
   * @returns Detached raw public-key entries.
   */
  static async getPublicKeys(input: MUIDFileLike): Promise<MUIDPublicKey[]> {
    return MajikUniversalIDMUID.getPublicKeys(input);
  }

  /**
   * Extract one public key from a MUID artifact without authenticating its identity.
   *
   * @param input - Complete MUID file or binary buffer.
   * @param namespace - Registered Majik Key identifier to resolve.
   * @returns Detached raw key bytes, or undefined when absent.
   */
  static async getPublicKey(
    input: MUIDFileLike,
    namespace: KeyId,
  ): Promise<Uint8Array | undefined> {
    return MajikUniversalIDMUID.getPublicKey(input, namespace);
  }



  /**
   * Add a public key to the identity's signed namespaced key set.
   *
   * The currently bound MajikKey must be unlocked and match this identity.
   * When publicKey is omitted, the method reads the namespace's public key
   * from that MajikKey. Otherwise, pass raw public-key bytes from the external
   * key source. Only stored, implemented Majik Key algorithms can be added.
   *
   * The SDK increments keysVersion, recomputes the v2 identity commitment,
   * signs it with the current bound key, and verifies the new hybrid
   * attestation before committing any in-memory changes. Legacy v1 records
   * are upgraded to the v2 identity profile by this operation.
   *
   * @param namespace - Registered Majik Key identifier for the new public key.
   * @param key - The currently bound, unlocked MajikKey used to authorize the change.
   * @param publicKey - Optional raw public-key bytes; defaults to key.getPublicKey(namespace).
   * @returns This identity after the updated key set and attestation are committed.
   * @throws {MajikUniversalIDKeyError} If the signer or proposed key is invalid.
   * @throws {MajikUniversalIDImmutableError} If this identity is not mutable.
   * @throws {MajikUniversalIDSigningError} If signing or attestation verification fails.
   */
  async addPublicKey(
    namespace: KeyId,
    key: MajikKey,
    publicKey?: Uint8Array,
  ): Promise<this> {
    this._assertNotRestricted();
    this._assertMutable("signing_key_set");
    this._assertPublicKeyMutationKey(key);

    const encodedPublicKey = this._encodeManagedPublicKey(
      key,
      namespace,
      publicKey,
    );
    const current = this._getCanonicalSigningKeySet();
    const existing = current.keys.find((entry) => entry.id === namespace);

    if (existing) {
      throw new MajikUniversalIDKeyError(
        `Public key namespace "${namespace}" already exists; use updatePublicKey() to replace it.`,
      );
    }

    await this._applyPublicKeySetMutation(key, current, [
      ...current.keys,
      { id: namespace, publicKey: encodedPublicKey },
    ]);
    return this;
  }

  /**
   * Remove a non-core public key from the identity's signed key set.
   *
   * The current bound MajikKey must be unlocked and signs the updated identity
   * commitment. This removes the key only from the MUID identity; it does not
   * erase key material from the MajikKey account itself.
   *
   * The four core keys are immutable within an identity and can only be
   * replaced through the key-rotation workflow.
   *
   * @param namespace - Registered Majik Key identifier to remove.
   * @param key - The currently bound, unlocked MajikKey used to authorize the change.
   * @returns This identity after the updated key set and attestation are committed.
   * @throws {MajikUniversalIDKeyError} If the signer is invalid or a core key is requested.
   * @throws {MajikUniversalIDImmutableError} If this identity is not mutable.
   * @throws {MajikUniversalIDSigningError} If signing or attestation verification fails.
   */
  async removePublicKey(
    namespace: KeyId,
    key: MajikKey,
  ): Promise<this> {
    this._assertNotRestricted();
    this._assertMutable("signing_key_set");
    this._assertPublicKeyMutationKey(key);

    if (!Object.values(KeyId).includes(namespace)) {
      throw new MajikUniversalIDKeyError(
        `Unknown Majik Key public-key namespace "${namespace}".`,
      );
    }

    if (MajikUniversalID._isCorePublicKey(namespace)) {
      throw new MajikUniversalIDKeyError(
        `Core public key "${namespace}" cannot be removed; use rotateKey() to replace the identity's bound key.`,
      );
    }

    const current = this._getCanonicalSigningKeySet();
    if (!current.keys.some((entry) => entry.id === namespace)) {
      throw new MajikUniversalIDKeyError(
        `Public key namespace "${namespace}" is not present.`,
      );
    }

    const nextKeys = current.keys.filter((entry) => entry.id !== namespace);
    await this._applyPublicKeySetMutation(key, current, nextKeys);
    return this;
  }

  /**
   * Replace the raw public-key bytes for an existing non-core namespace.
   *
   * The currently bound MajikKey must be unlocked and match this identity.
   * When publicKey is omitted, the method reads the replacement from that
   * MajikKey; otherwise it uses the supplied raw bytes.
   *
   * @param namespace - Existing registered Majik Key identifier to update.
   * @param key - The currently bound, unlocked MajikKey used to authorize the change.
   * @param publicKey - Optional replacement bytes; defaults to key.getPublicKey(namespace).
   * @returns This identity after the updated key set and attestation are committed.
   * @throws {MajikUniversalIDKeyError} If the signer is invalid, the entry is absent, or a core key is requested.
   * @throws {MajikUniversalIDImmutableError} If this identity is not mutable.
   * @throws {MajikUniversalIDSigningError} If signing or attestation verification fails.
   */
  async updatePublicKey(
    namespace: KeyId,
    key: MajikKey,
    publicKey?: Uint8Array,
  ): Promise<this> {
    this._assertNotRestricted();
    this._assertMutable("signing_key_set");
    this._assertPublicKeyMutationKey(key);

    if (MajikUniversalID._isCorePublicKey(namespace)) {
      throw new MajikUniversalIDKeyError(
        `Core public key "${namespace}" cannot be updated independently; use rotateKey() to replace the identity's bound key.`,
      );
    }

    const encodedPublicKey = this._encodeManagedPublicKey(
      key,
      namespace,
      publicKey,
    );
    const current = this._getCanonicalSigningKeySet();
    const index = current.keys.findIndex((entry) => entry.id === namespace);
    if (index < 0) {
      throw new MajikUniversalIDKeyError(
        `Public key namespace "${namespace}" is not present; use addPublicKey() first.`,
      );
    }
    if (current.keys[index]!.publicKey === encodedPublicKey) return this;

    const nextKeys = current.keys.map((entry) =>
      entry.id === namespace
        ? { id: namespace, publicKey: encodedPublicKey }
        : { ...entry },
    );
    await this._applyPublicKeySetMutation(key, current, nextKeys);
    return this;
  }



    /**
   * Verify the hybrid identity attestation for an identity v2 record.
   *
   * Legacy v1 identities predate this attestation profile and return false
   * from this method; their original integrity hash is still checked through
   * the legacy v1 verification path.
   *
   * @returns True only when the current v2 identity attestation verifies.
   */
  verifyIdentityAttestation(): boolean {
    if (this.#identity_version !== 2) return false;
    return MajikUniversalID._verifyIdentityAttestation(this.toJSON());
  }

/**
 * Base64-encoded ML-KEM-768 public key used for private-information encryption.
 */
  get mlKey(): Base64 {
    return this.#signing_key.ml_kem_public_key;
  }

/**
 * Version-aware SHA3-512 identity integrity digest.
 */
  get hash(): SHA3_512Hash {
    return this.#hash;
  }
/**
 * ISO 8601 timestamp at which this identity was created.
 */
  get timestamp(): ISODateTime {
    return this.#timestamp;
  }
/**
 * ISO 8601 timestamp of the most recent identity mutation.
 */
  get lastUpdate(): ISODateTime {
    return this.#last_update;
  }

  // ═══════════════════════════════════════════
  // GETTERS — Verification State
  // ═══════════════════════════════════════════

/**
 * Current identity verification tier derived from its verification state.
 */
  get tier(): IDTier {
    return this.#metadata.didit.tier;
  }
/**
 * Current lifecycle status of the identity's verification state.
 */
  get status(): IDStatus {
    return this.#metadata.didit.status;
  }
/**
 * Whether the identity has reached any tier above `UNVERIFIED`.
 */
  get isVerified(): boolean {
    return this.tier !== IDTier.UNVERIFIED;
  }
/**
 * Whether the identity has reached the `TRUSTED` verification tier.
 */
  get isTrusted(): boolean {
    return this.tier === IDTier.TRUSTED;
  }

  /** ISO 8601 timestamp of when this identity last reached a verified tier. */
  get verifiedAt(): ISODateTime | undefined {
    return this.#metadata.didit.verified_at;
  }

  /**
   * Whether this identity is mutable (tier === UNVERIFIED).
   * A verified identity is immutable until revokeVerification() succeeds.
   */
  get isMutable(): boolean {
    return this.tier === IDTier.UNVERIFIED;
  }

/**
 * Whether the post-verification revocation lock is currently active.
 */
  get isVerificationLocked(): boolean {
    const v = this.verifiedAt;
    return v ? isVerificationLocked(v) : false;
  }

/**
 * Number of days remaining in the verification revocation lock; zero when the lock has expired.
 */
  get verificationLockDaysRemaining(): number {
    const v = this.verifiedAt;
    return v ? verificationLockDaysRemaining(v) : 0;
  }

/**
 * Whether the linked user is currently restricted according to the synchronized user reference.
 */
  get isRestricted(): boolean {
    if (!this.#user_ref.is_restricted) return false;
    if (!this.#user_ref.restricted_until) return true;
    return new Date() < new Date(this.#user_ref.restricted_until);
  }

/**
 * Compact summary of the current verification tier, passed stages, and lock state.
 */
  get verificationSummary(): MajikIDVerificationSummary {
    const didit = this.#metadata.didit;
    return {
      id: this.#id,
      tier: didit.tier,
      status: didit.status,
      is_verified: didit.tier !== IDTier.UNVERIFIED,
      verified_at: didit.verified_at,
      didit_reference_id: didit.didit_reference_id,
      all_stages_passed: didit.all_stages_passed,
      completed_stages: [...didit.completed_stages],
      biometric_status:
        didit.liveness?.biometric_status ??
        (didit.face_match
          ? ((didit.face_match.face_match_passed ? "passed" : "failed") as any)
          : ("not_submitted" as any)),
      aml_clear:
        !didit.aml_screening?.is_pep && !didit.aml_screening?.is_sanctioned,
      ip_risk_level: didit.ip_analysis?.risk_level,
      user_verification: {
        email_verified: this.#user_ref.email_verified,
        phone_verified: this.#user_ref.phone_verified,
        identity_verified: this.#user_ref.identity_verified,
      },
      username: this.#username,
    };
  }

/**
 * Clear the username from the identity and its public profile.
 *
 * @returns This instance, for fluent updates.
 * @throws {MajikUniversalIDImmutableError} If the identity is immutable.
 */
  clearUsername(): this {
    this.#username = null;
    return this;
  }

  // ═══════════════════════════════════════════
  // GETTERS — Verification Stages
  // ═══════════════════════════════════════════

  /**
   * Returns the list of Didit stages that have been passed by this identity.
   * Derived directly from DiditVerification.completed_stages.
   *
   * Stages appear in the order they were completed, not enum declaration order.
   * An empty array means no stages have been passed (UNVERIFIED).
   */
  getPassedVerifications(): DiditStage[] {
    return [...this.#metadata.didit.completed_stages];
  }

  /**
   * Check whether a specific Didit stage has been passed.
   *
   * @param stage - A DiditStage enum value (e.g. DiditStage.LIVENESS)
   * @returns true if the stage appears in completed_stages, false otherwise
   *
   * @example
   * if (majikId.isVerificationPassed(DiditStage.PHONE_VERIFICATION)) {
   *   // phone has been OTP-verified
   * }
   */
  isVerificationPassed(stage: DiditStage): boolean {
    return this.#metadata.didit.completed_stages.includes(stage);
  }

  // ═══════════════════════════════════════════
  // GETTERS — Key & Data
  // ═══════════════════════════════════════════

  /** The single MajikKey bundle permanently bound to this identity. */
  get signingKey(): Readonly<MajikKeyPublicBundle> {
    return { ...this.#signing_key };
  }
/**
 * Read-only snapshot of the linked MajikUser account reference.
 */
  get userRef(): Readonly<MajikUserRef> {
    return { ...this.#user_ref };
  }
/**
 * Read-only identity settings, including privacy, security, notification, locale, and timezone preferences.
 */
  get settings(): Readonly<MajikIDSettings> {
    return JSON.parse(JSON.stringify(this.#settings));
  }

  /**
   * Returns metadata with the private field stripped of rehydrated data.
   * Access decrypted private info via the privateInfo getter instead.
   */
  get metadata(): Readonly<MajikIDMetadata> {
    return this._deepCopyMetadata(this.#metadata);
  }

  // ═══════════════════════════════════════════
  // GETTERS — Private Info
  // ═══════════════════════════════════════════

  /**
   * Whether private info has been decrypted and is available in this session.
   * Check this before accessing privateInfo to avoid throwing.
   */
  get isPrivateDecrypted(): boolean {
    return !!this.#metadata.private.rehydrated;
  }

  /**
   * The decrypted private personal info for this session.
   *
   * IMPORTANT: This is NEVER persisted — it exists only in memory.
   * toJSON() and toBase64() always strip this value.
   *
   * @throws MajikUniversalIDPrivateInfoLockedError if not yet decrypted.
   *         Check isPrivateDecrypted first, or call decryptPrivate(key).
   */
  get privateInfo(): Readonly<PrivatePersonalInfo> {
    const rehydrated = this.#metadata.private.rehydrated;
    if (!rehydrated) throw new MajikUniversalIDPrivateInfoLockedError();
    return { ...rehydrated };
  }

  // ═══════════════════════════════════════════
  // STATIC FACTORY — create()
  // ═══════════════════════════════════════════

  /**
   * Create a new MajikUniversalID from a MajikUser and an unlocked MajikKey.
   *
   * The key must be unlocked and contain the Ed25519, ML-DSA-87, and ML-KEM-768
   * entries required by this identity profile. Only public key material is
   * used during identity creation.
   *
   * Private personal info is immediately encrypted with the bound key's
   * ML-KEM-768 public key. The rehydrated value is kept in-memory so
   * privateInfo is accessible right after create() without a separate call.
   *
   * The identity starts at IDTier.UNVERIFIED.
   */
  static async create(
    user: MajikUser,
    key: MajikKey,
    options: CreateUniversalIDOptions,
  ): Promise<MajikUniversalID> {
    assertDefined(user, "user");
    assertDefined(key, "key");
    assertDefined(options, "options");
    assertNonEmptyString(options.account_id, "options.account_id");

    const userValidation = user.validate();
    if (!userValidation.isValid) {
      throw new MajikUniversalIDValidationError(
        `Invalid MajikUser: ${userValidation.errors.join(", ")}`,
      );
    }

    if (key.isLocked) {
      throw new MajikUniversalIDKeyError(
        "MajikKey must be unlocked to create a MajikUniversalID. Call key.unlock(passphrase) first.",
      );
    }
    assertHasSigningKeys(key);

    const id = uuidv7();
    const timestamp = now();

    // Preserve the fixed bundle as a compatibility projection while creating
    // the extensible namespaced key set used by the v2 identity commitment.
    const keyBundle = MajikUniversalID._buildKeyBundle(key, timestamp);
    const keySet = MajikUniversalID._buildKeySet(key);

    const userRef = MajikUniversalID._buildUserRef(user, timestamp);
    const publicProfile = MajikUniversalID._buildPublicProfile(user);
    const rawPrivate = MajikUniversalID._buildRawPrivateInfo(user);
    const didit = MajikUniversalID._buildEmptyDidit();
    const settings = MajikUniversalID._buildSettings(user, options);

    // Encrypt private info — uses the bound key's ML-KEM-768 public key only
    const privateField = await MajikUniversalID._encryptPrivateInfo(
      rawPrivate,
      key,
      options.privateInfoKemKeyId,
    );

    // Attach rehydrated so privateInfo is accessible immediately after create()
    privateField.rehydrated = rawPrivate;

    const hash = computeMUIDIdentityHashV2(
      id,
      user.id,
      timestamp,
      keySet,
      privateField.envelope,
    );

    const metadata: MajikIDMetadata = {
      schema_version: options.schema_version ?? SCHEMA_VERSION,
      public: publicProfile,
      private: privateField,
      didit,
      consent_log: [],
    };

    // Sign core identity fields with the hybrid Ed25519 + ML-DSA-87 signature
    const canonicalPayload = JSON.stringify({
      id,
      user_id: user.id,
      timestamp,
      hash,
    });
    const majikSig = await MajikSignature.v1.sign(canonicalPayload, key, {
      contentType: "application/majikid",
      timestamp,
    });

    const signature = MajikUniversalID._buildIDSignature(majikSig.toJSON(), [
      "id",
      "user_id",
      "timestamp",
      "hash",
    ]);

    return new MajikUniversalID({
      id,
      user_id: user.id,
      username: options?.username || null,
      account_id: options.account_id,
      public_key: key.publicKeyBase64,
      identity_version: 2,
      signing_key_set: keySet,
      signing_key: keyBundle,
      user_ref: userRef,
      metadata,
      signature,
      settings,
      timestamp,
      last_update: timestamp,
      hash,
    });
  }

  // ═══════════════════════════════════════════
  // SERIALIZATION
  // ═══════════════════════════════════════════

  /**
   * Serialize to a plain MajikID JSON object.
   *
   * GUARANTEED: the `rehydrated` field is ALWAYS stripped from the private
   * info. Only the encrypted envelope is persisted. This is enforced by
   * _serializeMetadata() and cannot be bypassed.
   */
  toJSON(): MajikUniversalIDJSON {
    return {
      id: this.#id,
      user_id: this.#user_id,
      username: this.#username,
      account_id: this.#account_id,
      public_key: this.#public_key,
      signing_key: { ...this.#signing_key },
      user_ref: { ...this.#user_ref },
      metadata: this._serializeMetadata(),
      signature: { ...this.#signature },
      settings: JSON.parse(JSON.stringify(this.#settings)),
      timestamp: this.#timestamp,
      last_update: this.#last_update,
      hash: this.#hash,
      ...(this.#identity_version === 2 && this.#signing_key_set
        ? {
            identity_version: 2 as const,
            signing_key_set: {
              ...this.#signing_key_set,
              keys: this.#signing_key_set.keys.map((entry) => ({ ...entry })),
            },
          }
        : {}),
    };
  }

/**
 * Serialize the full compatibility JSON representation as Base64-encoded UTF-8 JSON.
 *
 * Prefer `toBundle()` for split compact-row and `.muid` persistence.
 *
 * @returns Base64-encoded full identity JSON.
 */
  toBase64(): Base64 {
    try {
      return objectToBase64(this.toJSON());
    } catch (err) {
      throw new MajikUniversalIDError("Failed to serialize to base64", err);
    }
  }

  /**
   * Export the database-safe compact projection.
   *
   * The projection deliberately omits signing_key, signing_key_set, signature,
   * and metadata.private.envelope. The omitted cryptographic material is
   * carried by the companion .muid artifact. metadata.private remains
   * { encrypted: true }; decrypted rehydrated data is never included.
   */
  toCompact(): MajikUniversalIDCompactJSON {
    const metadata = this._serializeMetadata();
    return {
      compact_version: 1,
      identity_version: this.#identity_version,
      id: this.#id,
      user_id: this.#user_id,
      username: this.#username,
      account_id: this.#account_id,
      public_key: this.#public_key,
      user_ref: JSON.parse(JSON.stringify(this.#user_ref)),
      metadata: {
        schema_version: metadata.schema_version,
        public: JSON.parse(JSON.stringify(metadata.public)),
        private: { encrypted: true },
        didit: JSON.parse(JSON.stringify(metadata.didit)),
        ...(metadata.custom_claims !== undefined
          ? { custom_claims: JSON.parse(JSON.stringify(metadata.custom_claims)) }
          : {}),
        ...(metadata.consent_log !== undefined
          ? { consent_log: JSON.parse(JSON.stringify(metadata.consent_log)) }
          : {}),
      },
      settings: JSON.parse(JSON.stringify(this.#settings)),
      timestamp: this.#timestamp,
      last_update: this.#last_update,
      hash: this.#hash,
      signing_key_metadata: {
        kdf_version: this.#signing_key.kdf_version,
        registered_at: this.#signing_key.registered_at,
      },
    };
  }

  /**
   * Build the domain-independent .muid artifact.
   *
   * MUID is a structural container, not a trust decision. This method also
   * checks the in-memory identity hash and hybrid identity attestation before
   * writing the artifact.
   */
  toMUID(): MajikUniversalIDMUID {
    const record = this.toJSON();
    const signingKeySet =
      this.#identity_version === 2
        ? this.#signing_key_set
        : MajikUniversalID._buildKeySetFromLegacyBundle(this.#signing_key);

    if (!signingKeySet) {
      throw new MajikUniversalIDIntegrityError(
        "MUID v2 identity is missing its namespaced signing key set.",
      );
    }
    if (!verifyIDHash(record)) {
      throw new MajikUniversalIDIntegrityError(
        "Cannot export a MUID artifact because the identity integrity hash is invalid.",
      );
    }

    // Reuse the same attestation verifier for legacy records by supplying the
    // key set derived from their fixed-key compatibility projection. This
    // verifies the original signature without changing the legacy hash.
    const attestationRecord: MajikUniversalIDJSON = {
      ...record,
      identity_version: 2,
      signing_key_set: signingKeySet,
    };
    if (!MajikUniversalID._verifyIdentityAttestation(attestationRecord)) {
      throw new MajikUniversalIDIntegrityError(
        "Cannot export a MUID artifact because its hybrid identity attestation is invalid.",
      );
    }

    const normalizedKeySet = signingKeyToCBOR(signingKeySet);
    const keyMap = new Map(
      normalizedKeySet.keys.map((entry) => [
        entry.id,
        bytesToBase64(entry.publicKey),
      ]),
    );
    const signatureJSON = base64ToObject<MajikSignatureJSON>(
      this.#signature.serialized_envelope,
    );

    if (
      signatureJSON.version !== 1 ||
      signatureJSON.tsa !== undefined ||
      signatureJSON.signerId !== signingKeySet.fingerprint ||
      signatureJSON.signerEdPublicKey !== keyMap.get("classic:ed25519") ||
      signatureJSON.signerMlDsaPublicKey !== keyMap.get("pq:ml-dsa-87") ||
      this.#signature.algorithm !== SignatureAlgorithm.HYBRID_ED25519_ML_DSA_87 ||
      JSON.stringify(this.#signature.signed_fields) !==
        JSON.stringify(["id", "user_id", "timestamp", "hash"]) ||
      this.#signature.signed_at !== signatureJSON.timestamp ||
      this.#signature.signer_fingerprint !== signatureJSON.signerId ||
      this.#signature.signer_ed_public_key !== signatureJSON.signerEdPublicKey ||
      this.#signature.signer_ml_dsa_public_key !== signatureJSON.signerMlDsaPublicKey ||
      this.#signature.content_hash !== signatureJSON.contentHash ||
      this.#signature.ed_signature !== signatureJSON.edSignature ||
      this.#signature.ml_dsa_signature !== signatureJSON.mlDsaSignature
    ) {
      throw new MajikUniversalIDIntegrityError(
        "Identity signature projection does not match its serialized hybrid signature.",
      );
    }

    const compactSignature: MUIDCompactSignatureJSON = {
      v: 1,
      signerId: signatureJSON.signerId,
      contentHash: signatureJSON.contentHash,
      ...(signatureJSON.contentType !== undefined
        ? { contentType: signatureJSON.contentType }
        : {}),
      timestamp: signatureJSON.timestamp,
      edSignature: signatureJSON.edSignature,
      mlDsaSignature: signatureJSON.mlDsaSignature,
      ...(signatureJSON.allowlistHash !== undefined
        ? { allowlistHash: signatureJSON.allowlistHash }
        : {}),
      ...(signatureJSON.validUntil !== undefined
        ? { validUntil: signatureJSON.validUntil }
        : {}),
      ...(signatureJSON.versionChainHash !== undefined
        ? { versionChainHash: signatureJSON.versionChainHash }
        : {}),
      ...(signatureJSON.sessionContextHash !== undefined
        ? { sessionContextHash: signatureJSON.sessionContextHash }
        : {}),
    };

    const envelope = this.#metadata.private.envelope;
    return MajikUniversalIDMUID.fromDocument({
      version: 1,
      id: this.#id,
      signing_key: signingKeySet,
      signature: compactSignature,
      ...(envelope
        ? { private_info: envelope as MUIDPrivateInfoEnvelopeJSON }
        : {}),
    });
  }

    /**
   * Export the complete framed binary artifact for this identity.
   *
   * The artifact is generated only after toMUID() verifies the in-memory
   * identity integrity hash and hybrid identity attestation.
   *
   * @returns A new Uint8Array containing the complete MUID container.
   * @throws {MajikUniversalIDIntegrityError} If the identity hash or attestation is invalid.
   */
  toMUIDBytes(): Uint8Array {
    return this.toMUID().toBytes();
  }

    /**
   * Export the recommended split-persistence representation.
   *
   * Store compact as the queryable database record and muid as the
   * corresponding binary object in private, access-controlled object storage.
   * Keep the two values together as one logical identity record.
   *
   * @returns A versioned bundle containing the compact JSON projection and MUID bytes.
   * @throws {MajikUniversalIDIntegrityError} If the identity cannot be safely exported.
   */
  toBundle(): MajikUniversalIDBundle {
    return {
      version: 1,
      compact: this.toCompact(),
      muid: this.toMUIDBytes(),
    };
  }

/**
 * Return the full-record Base64 representation of this identity.
 *
 * @returns The same value produced by `toBase64()`.
 */
  toString(): string {
    return this.toBase64();
  }

  // ═══════════════════════════════════════════
  // DESERIALIZATION
  // ═══════════════════════════════════════════

    /**
   * Reconstruct a complete identity from its full JSON compatibility record.
   *
   * The input is preflighted and schema-validated before the version-aware
   * integrity hash is checked. Identity v2 records also have their hybrid
   * identity attestation verified. When a key is supplied, private-info
   * decryption is attempted after reconstruction; a decryption failure leaves
   * the identity locked and does not invalidate an otherwise valid record.
   *
   * @param json - Full identity JSON as an object or serialized JSON string.
   * @param options - Optional key for an in-memory private-info decryption attempt.
   * @returns The reconstructed identity.
   * @throws {MajikUniversalIDDeserializationError} If the input is malformed or unsupported.
   * @throws {MajikUniversalIDIntegrityError} If the identity hash or v2 attestation is invalid.
   */
  static async fromJSON(
    json: MajikUniversalIDJSON | string,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalID> {
    try {
      let raw: MajikUniversalIDJSON;
      if (typeof json === "string") {
        assertSafeJSONString(json, "MajikUniversalID JSON");
        try {
          raw = JSON.parse(json) as MajikUniversalIDJSON;
        } catch (error) {
          throw new MajikUniversalIDDeserializationError(
            "MajikUniversalID JSON is malformed.",
            error,
          );
        }
      } else {
        raw = json;
      }

      // Object inputs are also untrusted: reject deep, cyclic, accessor-backed,
      // exotic-prototype and oversized graphs before cloning or hashing them.
      assertSafeJSONInput(raw, "MajikUniversalID JSON");

      const data: MajikUniversalIDJSON = {
        ...raw,
        timestamp: normalizeISODateTime(raw.timestamp),
        last_update: normalizeISODateTime(raw.last_update),
      };

      MajikUniversalID._validateJSON(data);

      if (!verifyIDHash(data)) {
        throw new MajikUniversalIDIntegrityError(
          "Integrity hash mismatch — the stored hash does not match the computed hash " +
            "of the identity coordinates, namespaced public key set and private-info commitment. " +
            "The record may have been tampered with.",
        );
      }

      if (data.identity_version === 2 && !MajikUniversalID._verifyIdentityAttestation(data)) {
        throw new MajikUniversalIDIntegrityError(
          "MUID v2 identity attestation verification failed.",
        );
      }

      const instance = new MajikUniversalID({
        ...data,
        signing_key: data.signing_key,
      });

      // Attempt silent decryption if a key was provided
      if (options?.key) {
        await instance._tryDecryptPrivateSilently(options.key);
      }

      return instance;
    } catch (err) {
      if (err instanceof MajikUniversalIDError) throw err;
      throw new MajikUniversalIDDeserializationError(
        "Failed to parse MajikUniversalID from JSON" +
          (err instanceof Error ? ": " + err.message : ""),
        err,
      );
    }
  }

    /**
   * Reconstruct a full identity from its Base64-encoded JSON compatibility form.
   *
   * The decoded input follows the same preflight, validation, integrity, and
   * optional decryption behavior as fromJSON().
   *
   * @param b64 - Canonical Base64-encoded UTF-8 identity JSON.
   * @param options - Optional key for an in-memory private-info decryption attempt.
   * @returns The reconstructed identity.
   * @throws {MajikUniversalIDDeserializationError} If Base64 or the decoded JSON is invalid.
   * @throws {MajikUniversalIDIntegrityError} If the identity integrity check fails.
   */
  static async fromBase64(
    b64: Base64,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalID> {
    try {
      const decoded = decodeCanonicalBase64JSON(
        b64,
        "MajikUniversalID Base64",
      );
      return MajikUniversalID.fromJSON(
        decoded as MajikUniversalIDJSON,
        options,
      );
    } catch (err) {
      if (err instanceof MajikUniversalIDError) throw err;
      throw new MajikUniversalIDDeserializationError(
        "Failed to deserialize MajikUniversalID from base64" +
          (err instanceof Error ? ": " + err.message : ""),
        err,
      );
    }
  }

    /**
   * Reconstruct and cryptographically validate an identity from its split bundle.
   *
   * The compact projection and binary artifact are treated as untrusted input.
   * This method parses the artifact, cross-checks the identity ID, public keys,
   * signer fingerprint, private-envelope state, and compatibility projections,
   * then verifies the identity integrity hash and hybrid attestation.
   *
   * @param bundle - Versioned compact projection and companion MUID bytes.
   * @param options - Optional key for an in-memory private-info decryption attempt.
   * @returns A reconstructed domain identity after the bundle checks succeed.
   * @throws {MajikUniversalIDDeserializationError} If the bundle is malformed or mismatched.
   * @throws {MajikUniversalIDIntegrityError} If the reconstructed identity is not cryptographically valid.
   */
  static async fromBundle(
    bundle: MajikUniversalIDBundle,
    options?: FromJSONOptions,
  ): Promise<MajikUniversalID> {
    try {
      if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
        throw new MajikUniversalIDDeserializationError(
          "Unsupported or malformed MajikUniversalID bundle.",
        );
      }
      const bundlePrototype = Object.getPrototypeOf(bundle);
      if (bundlePrototype !== Object.prototype && bundlePrototype !== null) {
        throw new MajikUniversalIDDeserializationError(
          "MajikUniversalID bundle must be a plain object.",
        );
      }
      const bundleDescriptors = Object.getOwnPropertyDescriptors(bundle);
      for (const key of Reflect.ownKeys(bundleDescriptors)) {
        if (typeof key !== "string" || !["version", "compact", "muid"].includes(key)) {
          throw new MajikUniversalIDDeserializationError(
            "MajikUniversalID bundle contains unsupported fields.",
          );
        }
        const descriptor = bundleDescriptors[key];
        if (!descriptor.enumerable || !("value" in descriptor)) {
          throw new MajikUniversalIDDeserializationError(
            "MajikUniversalID bundle fields must be enumerable data properties.",
          );
        }
      }
      const bundleVersion = bundleDescriptors.version?.value;
      const compact = bundleDescriptors.compact?.value as MajikUniversalIDCompactJSON;
      const muidInput = bundleDescriptors.muid?.value as MajikUniversalIDBundle["muid"];
      if (bundleVersion !== 1 || !compact || typeof compact !== "object" ||
          Array.isArray(compact) || compact.compact_version !== 1) {
        throw new MajikUniversalIDDeserializationError(
          "Unsupported or malformed MajikUniversalID bundle.",
        );
      }
      assertSafeJSONInput(compact, "MajikUniversalID compact projection");
      if (compact.identity_version !== 1 && compact.identity_version !== 2) {
        throw new MajikUniversalIDDeserializationError(
          "Compact identity_version must be 1 or 2.",
        );
      }
      if (
        !compact.metadata ||
        typeof compact.metadata !== "object" ||
        !compact.metadata.private ||
        compact.metadata.private.encrypted !== true ||
        Object.keys(compact.metadata.private).some((key) => key !== "encrypted")
      ) {
        throw new MajikUniversalIDDeserializationError(
          "Compact metadata.private must contain only encrypted: true; the envelope belongs in the .muid artifact.",
        );
      }
      if (
        !compact.signing_key_metadata ||
        (compact.signing_key_metadata.kdf_version !== 1 &&
          compact.signing_key_metadata.kdf_version !== 2) ||
        typeof compact.signing_key_metadata.registered_at !== "string"
      ) {
        throw new MajikUniversalIDDeserializationError(
          "Compact signing_key_metadata is missing or invalid.",
        );
      }

      if (
        !(muidInput instanceof Uint8Array) &&
        !(muidInput instanceof ArrayBuffer) &&
        !(typeof Blob !== "undefined" && muidInput instanceof Blob)
      ) {
        throw new MajikUniversalIDDeserializationError(
          "MajikUniversalID bundle muid must be Blob, Uint8Array or ArrayBuffer.",
        );
      }
      const artifact = await MajikUniversalIDMUID.from(muidInput);
      const document = artifact.toJSON();
      if (document.id !== compact.id) {
        throw new MajikUniversalIDIntegrityError(
          "Compact identity ID does not match the .muid artifact ID.",
        );
      }

      const keyMap = new Map(
        document.signing_key.keys.map((entry) => [entry.id, entry.publicKey]),
      );
      const fingerprint = document.signing_key.fingerprint;
      if (document.signature.signerId !== fingerprint) {
        throw new MajikUniversalIDIntegrityError(
          "MUID identity signature signer does not match its key-set fingerprint.",
        );
      }

      const x25519 = keyMap.get("classic:x25519");
      const ed25519 = keyMap.get("classic:ed25519");
      const mlKem = keyMap.get("pq:ml-kem-768");
      const mlDsa = keyMap.get("pq:ml-dsa-87");
      if (!x25519 || !ed25519 || !mlKem || !mlDsa) {
        throw new MajikUniversalIDDeserializationError(
          "MUID artifact is missing one or more required core public keys.",
        );
      }
      if (compact.public_key !== x25519) {
        throw new MajikUniversalIDIntegrityError(
          "Compact public_key does not match the .muid X25519 public key.",
        );
      }

      const signingKey: MajikKeyPublicBundle = {
        fingerprint,
        x25519_public_key:
          x25519 as MajikKeyPublicBundle["x25519_public_key"],
        ed_public_key: ed25519 as MajikKeyPublicBundle["ed_public_key"],
        ml_dsa_public_key: mlDsa as MajikKeyPublicBundle["ml_dsa_public_key"],
        ml_kem_public_key: mlKem as MajikKeyPublicBundle["ml_kem_public_key"],
        kdf_version: compact.signing_key_metadata.kdf_version,
        registered_at: normalizeISODateTime(
          compact.signing_key_metadata.registered_at,
        ),
      };

      const compactSignature = document.signature;
      const signatureJSON: MajikSignatureJSON = {
        version: 1,
        signerId: compactSignature.signerId,
        signerEdPublicKey: ed25519,
        signerMlDsaPublicKey: mlDsa,
        contentHash: compactSignature.contentHash,
        ...(compactSignature.contentType !== undefined
          ? { contentType: compactSignature.contentType }
          : {}),
        timestamp: compactSignature.timestamp,
        edSignature: compactSignature.edSignature,
        mlDsaSignature: compactSignature.mlDsaSignature,
        ...(compactSignature.allowlistHash !== undefined
          ? { allowlistHash: compactSignature.allowlistHash }
          : {}),
        ...(compactSignature.validUntil !== undefined
          ? { validUntil: compactSignature.validUntil }
          : {}),
        ...(compactSignature.versionChainHash !== undefined
          ? { versionChainHash: compactSignature.versionChainHash }
          : {}),
        ...(compactSignature.sessionContextHash !== undefined
          ? { sessionContextHash: compactSignature.sessionContextHash }
          : {}),
      };

      const metadata: MajikIDMetadata = {
        ...compact.metadata,
        private: {
          encrypted: true,
          ...(document.private_info
            ? {
                envelope:
                  document.private_info as MUIDPrivateInfoEnvelopeJSON,
              }
            : {}),
        },
      };

      const full: MajikUniversalIDJSON = {
        identity_version: compact.identity_version,
        id: compact.id,
        user_id: compact.user_id,
        username: compact.username,
        account_id: compact.account_id,
        public_key: compact.public_key,
        signing_key: signingKey,
        user_ref: compact.user_ref,
        metadata,
        signature: MajikUniversalID._buildIDSignature(
          signatureJSON,
          ["id", "user_id", "timestamp", "hash"],
        ),
        settings: compact.settings,
        // Database exports may use PostgreSQL timestamp formatting rather
        // than canonical ISO 8601. Normalize before checking the signature,
        // because the signer committed to the canonical timestamp string.
        timestamp: normalizeISODateTime(compact.timestamp),
        last_update: normalizeISODateTime(compact.last_update),
        hash: compact.hash,
        ...(compact.identity_version === 2
          ? { signing_key_set: document.signing_key }
          : {}),
      };

      // Verify the binary-carried attestation for both current and legacy
      // identity hashes. Legacy records retain their v1 hash; the temporary
      // v2-shaped verifier input is used only for the same signed coordinates.
      const attestationRecord: MajikUniversalIDJSON = {
        ...full,
        identity_version: 2,
        signing_key_set: document.signing_key,
      };
      if (!MajikUniversalID._verifyIdentityAttestation(attestationRecord)) {
        throw new MajikUniversalIDIntegrityError(
          "MUID bundle hybrid identity attestation verification failed.",
        );
      }

      return await MajikUniversalID.fromJSON(full, options);
    } catch (err) {
      if (err instanceof MajikUniversalIDError) throw err;
      throw new MajikUniversalIDDeserializationError(
        "Failed to reconstruct MajikUniversalID from its compact bundle.",
        err,
      );
    }
  }

  // ═══════════════════════════════════════════
  // PRIVATE INFO — DECRYPT & SHARE
  // ═══════════════════════════════════════════

  /**
   * Decrypt and rehydrate private personal info with the provided MajikKey.
   *
   * On success: `isPrivateDecrypted` becomes true, `privateInfo` is accessible.
   * On failure: returns `{ success: false, reason }` — NEVER throws.
   * If already decrypted in this session, returns the cached value immediately.
   *
   * @param key - The bound MajikKey. Must be unlocked. Fingerprint must match
   *              signing_key.fingerprint.
   */
  async decryptPrivate(key: MajikKey): Promise<DecryptPrivateResult> {
    // Already rehydrated — return cached
    if (this.#metadata.private.rehydrated) {
      return { success: true, data: { ...this.#metadata.private.rehydrated } };
    }

    if (!key) {
      return { success: false, reason: "No key provided" };
    }
    if (key.isLocked) {
      return {
        success: false,
        reason: "MajikKey is locked — call key.unlock(passphrase) first",
      };
    }
    if (key.fingerprint !== this.#signing_key.fingerprint) {
      return {
        success: false,
        reason: `Key fingerprint '${key.fingerprint}' does not match the bound key '${this.#signing_key.fingerprint}'`,
      };
    }
    try {
      const decrypted = await this._decryptEnvelope(key);
      this.#metadata = {
        ...this.#metadata,
        private: { ...this.#metadata.private, rehydrated: decrypted },
      };
      return { success: true, data: { ...decrypted } };
    } catch (err) {
      return {
        success: false,
        reason: err instanceof Error ? err.message : "Decryption failed",
      };
    }
  }

  /**
   * Share private info with one or more recipients by re-encrypting it for
   * their MajikKeys using MajikEnvelope group encryption.
   *
   * Returns a MajikEnvelope scanner string (`~*$MJKMSG:<base64>`) that each
   * recipient can decrypt with their own MajikKey:
   *
   *   const env = MajikEnvelope.fromScannerString(scannerString);
   *   const json = await env.decrypt({ fingerprint, mlKemSecretKey });
   *   const privateInfo: PrivatePersonalInfo = JSON.parse(json);
   *
   * The sender's key is always included as a recipient so the sender can
   * decrypt their own share string. Recipients list is deduplicated by
   * fingerprint. This does NOT mutate the current instance.
   *
   * @param options.senderKey  - Unlocked bound MajikKey (used to decrypt first)
   * @param options.recipients - One or more MajikKey instances to share with
   *                             (only KeyId.ML_KEM_768 public material is used — no unlock required)
   * @returns MajikEnvelope scanner string
   */
  async sharePrivate(options: SharePrivateOptions): Promise<string> {
    assertDefined(options, "options");
    assertDefined(options.senderKey, "options.senderKey");
    if (!options.recipients?.length) {
      throw new MajikUniversalIDValidationError(
        "At least one recipient key is required",
        "options.recipients",
      );
    }

    const { senderKey, recipients } = options;

    if (senderKey.isLocked) {
      throw new MajikUniversalIDKeyError(
        "senderKey is locked — call senderKey.unlock(passphrase) first",
      );
    }
    if (senderKey.fingerprint !== this.#signing_key.fingerprint) {
      throw new MajikUniversalIDKeyNotFoundError(senderKey.fingerprint);
    }
    // Decrypt if not already rehydrated, then re-encrypt with MJKMSG V1.
    const plaintext: PrivatePersonalInfo =
      this.#metadata.private.rehydrated ??
      (await this._decryptEnvelope(senderKey));

    try {
      return await sharePrivateInfoV1(
        plaintext,
        senderKey,
        recipients,
        options.kemKeyId,
        this.#metadata.private.envelope,
      );
    } catch (error) {
      throw new MajikUniversalIDPrivateInfoEncryptionError(
        "Failed to share encrypted private information",
        error,
      );
    }
  }

  // ═══════════════════════════════════════════
  // CONTENT SIGNING
  // (requires isMutable — verified identities cannot add new signatures)
  // ═══════════════════════════════════════════

    /**
   * Create a hybrid signature over arbitrary content using the identity's bound key.
   *
   * The operation requires a mutable, unrestricted identity and an unlocked
   * MajikKey whose fingerprint matches the identity's active signing key.
   *
   * @param content - UTF-8 text or raw bytes to sign.
   * @param key - Unlocked bound MajikKey.
   * @param options - Optional Majik Signature metadata and content-type settings.
   * @returns The created MajikSignature.
   * @throws {MajikUniversalIDImmutableError} If the identity is not mutable.
   * @throws {MajikUniversalIDSigningError} If the key is locked or signing fails.
   * @throws {MajikUniversalIDKeyNotFoundError} If the key is not bound to this identity.
   */
  async signContent(
    content: Uint8Array | string,
    key: MajikKey,
    options?: SignOptions & { label?: string },
  ): Promise<MajikSignatureRecordV1> {
    this._assertMutable("signContent");
    this._assertNotRestricted();
    assertDefined(key, "key");
    assertDefined(content, "content");

    if (key.isLocked) {
      throw new MajikUniversalIDSigningError(
        "MajikKey is locked. Call key.unlock(passphrase) first.",
      );
    }
    assertHasSigningKeys(key);
    this._assertBoundKey(key.fingerprint);

    try {
      const sig = await MajikSignature.v1.sign(content, key, options);

      this._touch();
      return sig;
    } catch (err) {
      if (err instanceof MajikUniversalIDError) throw err;
      throw new MajikUniversalIDSigningError("Failed to sign content", err);
    }
  }

    /**
   * Sign a file and embed its hybrid signature using the identity's bound key.
   *
   * The operation requires a mutable, unrestricted identity and an unlocked
   * MajikKey whose fingerprint matches the active identity key.
   *
   * @param file - File contents to sign.
   * @param key - Unlocked bound MajikKey.
   * @param options - Optional content type, timestamp, MIME type, and label.
   * @returns The signed Blob, signature object, selected handler, and MIME type.
   * @throws {MajikUniversalIDImmutableError} If the identity is not mutable.
   * @throws {MajikUniversalIDSigningError} If the key is locked or file signing fails.
   * @throws {MajikUniversalIDKeyNotFoundError} If the key is not bound to this identity.
   */
  async signFile(
    file: Blob,
    key: MajikKey,
    options?: {
      contentType?: string;
      timestamp?: string;
      mimeType?: string;
      label?: string;
    },
  ): Promise<{
    blob: Blob;
    signature: MajikSignatureRecordV1;
    handler: string;
    mimeType: string;
  }> {
    this._assertMutable("signFile");
    this._assertNotRestricted();
    assertDefined(file, "file");
    assertDefined(key, "key");

    if (key.isLocked) {
      throw new MajikUniversalIDSigningError(
        "MajikKey is locked. Call key.unlock(passphrase) first.",
      );
    }
    assertHasSigningKeys(key);
    this._assertBoundKey(key.fingerprint);

    try {
      const result = await MajikSignature.v1.signFile(file, key, {
        contentType: options?.contentType,
        timestamp: options?.timestamp,
        mimeType: options?.mimeType,
      });

      this._touch();
      return result as any;
    } catch (err) {
      if (err instanceof MajikUniversalIDError) throw err;
      throw new MajikUniversalIDSigningError("Failed to sign file", err);
    }
  }

  // ═══════════════════════════════════════════
  // CONTENT VERIFICATION
  // (read-only — no mutable requirement)
  // ═══════════════════════════════════════════

    /**
   * Verify a hybrid signature against this identity's active or historical keys.
   *
   * Both Ed25519 and ML-DSA-87 verification must pass. When a signer does not
   * match the active key, supply the authoritative key-generation history to
   * determine whether the signature belongs to a prior identity generation
   * and whether its signing timestamp falls within that generation's lifetime.
   *
   * @param content - Original UTF-8 text or bytes that were signed.
   * @param signature - MajikSignature instance, JSON representation, or serialized signature.
   * @param context - Optional caller-provided verification context label.
   * @param keyHistory - Optional identity key-generation ledger for historical signer resolution.
   * @returns A structured validity result, including signer registration and trust level.
   */
  verifyContent(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON | string,
    context?: string,
    keyHistory?: KeyGenerationRecord[],
  ): ContentVerificationResult {
    assertDefined(content, "content");
    assertDefined(signature, "signature");

    try {
      const sig =
        typeof signature === "string"
          ? MajikSignatureRecordV1.deserialize(signature)
          : signature instanceof MajikSignatureRecordV1
            ? signature
            : MajikSignature.v1.fromJSON(signature as MajikSignatureJSON);

      const signerId = sig.signerId;
      const sigJson = sig.toJSON();

      // ── Fast path: current active key ──────────────────────────────────
      if (signerId === this.#signing_key.fingerprint) {
        const publicKeys = bundleToSignerKeys(this.#signing_key);
        const result: VerificationResult = MajikSignature.v1.verify(
          content,
          sig,
          publicKeys,
        );
        return {
          valid: result.valid,
          signer_fingerprint: signerId,
          signer_registered: true,
          content_hash: result.contentHash,
          signed_at: result.timestamp,
          content_type: result.contentType,
          trust_level: result.valid ? "active_at_signing" : undefined,
          reason: result.valid ? undefined : (result as any).reason,
        };
      }

      // ── Historical path: look up the generation ledger ─────────────────
      if (!keyHistory?.length) {
        return {
          valid: false,
          signer_fingerprint: signerId,
          signer_registered: false,
          trust_level: "unknown_signer",
          reason:
            `Signer fingerprint '${signerId}' does not match the current bound key, ` +
            `and no key history was provided to check past generations.`,
        };
      }

      const generation = keyHistory.find((g) => g.fingerprint === signerId);
      if (!generation) {
        return {
          valid: false,
          signer_fingerprint: signerId,
          signer_registered: false,
          trust_level: "unknown_signer",
          reason: `Signer fingerprint '${signerId}' was never bound to this identity.`,
        };
      }

      // ── Hash-commitment check — confirms embedded keys match what we issued ──
      const recomputedHash = computeBundleHash(
        signatureToSigningKeyMaterial(sigJson),
      );
      if (recomputedHash !== generation.bundle_hash) {
        return {
          valid: false,
          signer_fingerprint: signerId,
          signer_registered: true,
          trust_level: "key_mismatch",
          reason:
            `Key material embedded in this signature does not match this identity's ` +
            `registered binding for fingerprint '${signerId}'. This may indicate a forged ` +
            `or substituted key.`,
        };
      }

      // ── Time-window check — was this key authoritative when signed? ────
      const signedAt = new Date(sigJson.timestamp).getTime();
      const activatedAt = new Date(generation.activated_at).getTime();
      const deactivatedAt = generation.deactivated_at
        ? new Date(generation.deactivated_at).getTime()
        : Infinity;

      if (signedAt < activatedAt) {
        return {
          valid: false,
          signer_fingerprint: signerId,
          signer_registered: true,
          trust_level: "signed_before_activation",
          reason: `Signature timestamp predates this key's activation on ${generation.activated_at} — possible clock skew or backdating.`,
        };
      }
      if (signedAt >= deactivatedAt) {
        return {
          valid: false,
          signer_fingerprint: signerId,
          signer_registered: true,
          trust_level: "signed_after_rotation",
          reason: `This key was rotated out on ${generation.deactivated_at}, but this signature claims to be signed after that date. Treat as tampered or a reused/compromised key.`,
        };
      }

      // ── Passed hash + window checks — run the actual crypto verify ─────
      const publicKeys = {
        signerId,
        edPublicKey: base64ToBytes(sigJson.signerEdPublicKey),
        mlDsaPublicKey: base64ToBytes(sigJson.signerMlDsaPublicKey),
      };
      const result: VerificationResult = MajikSignature.v1.verify(
        content,
        sig,
        publicKeys,
      );

      return {
        valid: result.valid,
        signer_fingerprint: signerId,
        signer_registered: true,
        content_hash: result.contentHash,
        signed_at: result.timestamp,
        content_type: result.contentType,
        trust_level: result.valid ? "historically_valid" : undefined,
        reason: result.valid ? undefined : (result as any).reason,
      };
    } catch (err) {
      if (err instanceof MajikUniversalIDError) throw err;
      throw new MajikUniversalIDVerificationError(
        "Content verification failed unexpectedly",
        err,
      );
    }
  }

    /**
   * Verify the embedded Majik Signature in a file against this identity.
   *
   * The active key is checked first. When key history is supplied, historical
   * generations are also considered and the signature timestamp is checked
   * against the generation's activation and deactivation interval.
   *
   * @param file - File containing an embedded Majik Signature.
   * @param context - Optional caller-provided verification context label.
   * @param keyHistory - Optional authoritative key-generation ledger. Without it,
   *   only the current bound key can be resolved.
   * @returns A structured file-verification result including the selected handler.
   */
  async verifyFile(
    file: Blob,
    context?: string,
    keyHistory?: KeyGenerationRecord[],
  ): Promise<FileVerificationResult> {
    assertDefined(file, "file");

    try {
      const signatures = await MajikSignature.v1.extractFrom(file);

      if (!signatures.length) {
        return {
          valid: false,
          signer_fingerprint: "",
          signer_registered: false,
          reason: "No embedded MajikSignature found in file",
        };
      }

      // ── Fast path: current active key ───────────────────────────────────
      const currentMatch = signatures.find(
        (s) => s.signerId === this.#signing_key.fingerprint,
      );

      if (currentMatch) {
        const publicKeys = bundleToSignerKeys(this.#signing_key);
        const results = await MajikSignature.v1.verifyFile(file, publicKeys, {
          expectedSignerId: this.#signing_key.fingerprint,
        });
        const result = results[0];
        return {
          valid: result.valid,
          signer_fingerprint: result.signerId ?? this.#signing_key.fingerprint,
          signer_registered: true,
          content_hash: result.contentHash,
          signed_at: result.timestamp,
          content_type: result.contentType,
          handler: result.handler,
          trust_level: result.valid ? "active_at_signing" : undefined,
          reason: result.valid ? undefined : result.reason,
        };
      }

      // ── Historical path ──────────────────────────────────────────────────
      if (!keyHistory?.length) {
        return {
          valid: false,
          signer_fingerprint: signatures[0].signerId,
          signer_registered: false,
          trust_level: "unknown_signer",
          reason:
            "No signature found matching the current bound key, and no key " +
            "history was provided to check past generations.",
        };
      }

      const historicalMatch = signatures.find((s) =>
        keyHistory.some((g) => g.fingerprint === s.signerId),
      );

      if (!historicalMatch) {
        return {
          valid: false,
          signer_fingerprint: signatures[0].signerId,
          signer_registered: false,
          trust_level: "unknown_signer",
          reason:
            "No signature found matching any key ever bound to this MajikID.",
        };
      }

      const sigJson = historicalMatch.toJSON();
      const generation = keyHistory.find(
        (g) => g.fingerprint === historicalMatch.signerId,
      )!;

      // ── Hash-commitment check ─────────────────────────────────────────────
      const recomputedHash = computeBundleHash(
        signatureToSigningKeyMaterial(sigJson),
      );
      if (recomputedHash !== generation.bundle_hash) {
        return {
          valid: false,
          signer_fingerprint: historicalMatch.signerId,
          signer_registered: true,
          trust_level: "key_mismatch",
          reason:
            `Key material embedded in this signature does not match this identity's ` +
            `registered binding for fingerprint '${historicalMatch.signerId}'. This may ` +
            `indicate a forged or substituted key.`,
        };
      }

      // ── Time-window check ─────────────────────────────────────────────────
      const signedAt = new Date(sigJson.timestamp).getTime();
      const activatedAt = new Date(generation.activated_at).getTime();
      const deactivatedAt = generation.deactivated_at
        ? new Date(generation.deactivated_at).getTime()
        : Infinity;

      if (signedAt < activatedAt) {
        return {
          valid: false,
          signer_fingerprint: historicalMatch.signerId,
          signer_registered: true,
          trust_level: "signed_before_activation",
          reason: `Signature timestamp predates this key's activation on ${generation.activated_at} — possible clock skew or backdating.`,
        };
      }
      if (signedAt >= deactivatedAt) {
        return {
          valid: false,
          signer_fingerprint: historicalMatch.signerId,
          signer_registered: true,
          trust_level: "signed_after_rotation",
          reason: `This key was rotated out on ${generation.deactivated_at}, but this signature claims to be signed after that date. Treat as tampered or a reused/compromised key.`,
        };
      }

      // ── Passed hash + window checks — run the actual crypto verify ────────
      const publicKeys = {
        signerId: historicalMatch.signerId,
        edPublicKey: base64ToBytes(sigJson.signerEdPublicKey),
        mlDsaPublicKey: base64ToBytes(sigJson.signerMlDsaPublicKey),
      };
      const results = await MajikSignature.v1.verifyFile(file, publicKeys, {
        expectedSignerId: historicalMatch.signerId,
      });
      const result = results[0];

      return {
        valid: result.valid,
        signer_fingerprint: historicalMatch.signerId,
        signer_registered: true,
        content_hash: result.contentHash,
        signed_at: result.timestamp,
        content_type: result.contentType,
        handler: result.handler,
        trust_level: result.valid ? "historically_valid" : undefined,
        reason: result.valid ? undefined : result.reason,
      };
    } catch (err) {
      if (err instanceof MajikUniversalIDError) throw err;
      throw new MajikUniversalIDVerificationError(
        "File verification failed",
        err,
      );
    }
  }

    /**
   * Convenience wrapper for verifying UTF-8 text content.
   *
   * This delegates to verifyContent() and preserves its active-key and
   * historical-key resolution behavior.
   *
   * @param text - Original text that was signed.
   * @param signature - MajikSignature instance, JSON representation, or serialized signature.
   * @param context - Optional caller-provided verification context label.
   * @param keyHistory - Optional authoritative key-generation ledger.
   * @returns The structured content-verification result.
   */
  verifyText(
    text: string,
    signature: MajikSignatureJSON | string,
    context?: string,
    keyHistory?: KeyGenerationRecord[],
  ): ContentVerificationResult {
    return this.verifyContent(text, signature, context, keyHistory);
  }

  // ═══════════════════════════════════════════
  // DIDIT — WEBHOOK PROCESSING
  // (does NOT require isMutable — it IS the graduation path)
  // ═══════════════════════════════════════════

  /**
   * Process an incoming Didit webhook payload.
   * Verifies HMAC, maps to typed structures, graduates IDTier, and returns
   * actions for the caller to apply on the linked MajikUser.
   *
   * IMPORTANT: vendor_data in the webhook must equal this MajikUniversalID.id.
   */
  async processWebhook(
    payload: DiditWebhookPayload,
    headers: DiditWebhookHeaders,
    secret: string,
  ): Promise<WebhookProcessResult> {
    assertDefined(payload, "payload");
    assertDefined(headers, "headers");
    assertNonEmptyString(secret, "webhook secret");

    if (payload.vendor_data && payload.vendor_data !== this.#id) {
      throw new MajikUniversalIDWebhookPayloadError(
        `Webhook vendor_data '${payload.vendor_data}' does not match this MajikID '${this.#id}'. ` +
          "Ensure you pass MajikUniversalID.id as vendor_data when creating the Didit session.",
      );
    }

    const previousTier = this.#metadata.didit.tier;
    const result = diditMapper.map(payload, {
      verification_id: uuidv7(),
      majik_id: this.#id,
      user_id: this.#user_id,
      existing: this.#metadata.didit,
    });

    if (!result) {
      return {
        success: true,
        session_id: payload.session_id,
        session_status: payload.status,
        previous_tier: previousTier,
        new_tier: previousTier,
        tier_changed: false,
        all_stages_passed: false,
        updated_stages: [],
        user_sync_actions: [],
      };
    }

    this.#metadata = { ...this.#metadata, didit: result.verification };
    const userSyncActions = this._computeUserSyncActions(result, previousTier);
    this._applyUserRefSync(result);
    this._touch();

    return {
      success: true,
      session_id: payload.session_id,
      session_status: payload.status,
      previous_tier: previousTier,
      new_tier: result.verification.tier,
      tier_changed: result.verification.tier !== previousTier,
      all_stages_passed: result.all_stages_passed,
      updated_stages: result.updated_stages,
      user_sync_actions: userSyncActions,
      extracted_personal_data: result.extracted_personal_data,
    };
  }

  /** Apply a DiditMapperResult directly (after external image hashing). */
  applyDiditResult(result: DiditMapperResult): this {
    assertDefined(result, "result");
    this.#metadata = { ...this.#metadata, didit: result.verification };
    this._applyUserRefSync(result);
    this._touch();
    return this;
  }

  // ═══════════════════════════════════════════
  // DIDIT — VERIFICATION LIFECYCLE
  // ═══════════════════════════════════════════

  /**
   * Revoke all Didit verification and reset to UNVERIFIED.
   * Throws MajikUniversalIDVerificationLockedError if verified within 30 days.
   * Safe no-op if already UNVERIFIED.
   *
   * @param reason - Required justification stored in the audit trail
   */
  revokeVerification(reason: string): this {
    assertNonEmptyString(reason, "reason");
    if (this.tier === IDTier.UNVERIFIED) return this;

    const verifiedAt = this.verifiedAt;
    if (verifiedAt && isVerificationLocked(verifiedAt)) {
      throw new MajikUniversalIDVerificationLockedError(
        verifiedAt,
        verificationLockDaysRemaining(verifiedAt),
      );
    }

    this.#metadata = {
      ...this.#metadata,
      didit: {
        ...MajikUniversalID._buildEmptyDidit(),
        rejection_reason: reason,
        re_verification_required: false,
      },
    };

    this.#user_ref = {
      ...this.#user_ref,
      identity_verified: false,
      phone_verified: false,
      last_synced_at: now(),
    };

    this._touch();
    return this;
  }

  /** Flag for re-verification (admin). Does NOT unlock the identity. */
  requireReverification(reason?: string): this {
    this.#metadata = {
      ...this.#metadata,
      didit: {
        ...this.#metadata.didit,
        re_verification_required: true,
        rejection_reason: reason ?? this.#metadata.didit.rejection_reason,
      },
    };
    this._touch();
    return this;
  }

  /**
   * Rotate this identity's bound MajikKey.
   *
   * Always forces re-verification — tier drops to PENDING_REVERIFICATION and
   * re_verification_required is set. Private info's envelope is cleared
   * (not re-encrypted) — since every rotation forces full Didit reverification
   * anyway, there is no need to decrypt/re-encrypt the old envelope, and an
   * unrecoverable old key is never a blocker for private-info continuity.
   *
   * Cooldown/cap enforcement is NOT done here — this is a pure domain state
   * transition. The server layer checks the generation ledger against
   * cooldown/cap policy BEFORE calling this method.
   *
   * @param newKey - Unlocked MajikKey with signing keys — the new bound key.
   * @param options.reason - "voluntary" | "compromised"
   * @param options.oldKey - Optionally the outgoing key, if still available and
   *   unlocked, to co-sign a rotation certificate as evidence of authorized
   *   handoff. Omit when the old key is lost/stolen — authorization then
   *   falls to step-up auth at the server layer.
   */
  async rotateKey(
    user: MajikUser,
    newKey: MajikKey,
    options: { reason: RotationReason; oldKey?: MajikKey },
  ): Promise<{
    newGeneration: Omit<KeyGenerationRecord, "id" | "muid_id">;
    rotationCertificate?: MajikSignatureJSON;
  }> {
    this._assertNotRestricted();
    assertDefined(newKey, "newKey");
    assertDefined(options?.reason, "options.reason");

    if (newKey.isLocked) {
      throw new MajikUniversalIDKeyError(
        "New MajikKey must be unlocked to rotate. Call key.unlock(passphrase) first.",
      );
    }
    assertHasSigningKeys(newKey);

    if (newKey.fingerprint === this.#signing_key.fingerprint) {
      throw new MajikUniversalIDValidationError(
        "New key is identical to the current bound key — nothing to rotate.",
        "newKey",
      );
    }

    const timestamp = now();
    let rotationCertificate: MajikSignatureJSON | undefined;
    let authorizedVia: RotationAuthorizedVia = "step_up_auth";

    if (options.oldKey && !options.oldKey.isLocked) {
      if (options.oldKey.fingerprint !== this.#signing_key.fingerprint) {
        throw new MajikUniversalIDKeyNotFoundError(options.oldKey.fingerprint);
      }
      const certPayload = JSON.stringify({
        new_fingerprint: newKey.fingerprint,
        timestamp,
      });
      const certSig = await MajikSignature.v1.sign(certPayload, options.oldKey, {
        contentType: "application/vnd.majikah.mjksig",
        timestamp,
      });
      rotationCertificate = certSig.toJSON();
      authorizedVia = "old_key_signature";
    }

    const newKeyBundle = MajikUniversalID._buildKeyBundle(newKey, timestamp);
    const bundleHash = computeBundleHash(
      bundleToSigningKeyMaterial(newKeyBundle),
    );

    // ── Recompute the ID integrity hash against the NEW key material ─────────
    // This was previously omitted — #hash stayed frozen at creation-time
    // values, causing verifyIDHash() to fail on every rotated record.
    const newKeySet = MajikUniversalID._buildKeySet(newKey);
    const newIDHash = computeMUIDIdentityHashV2(
      this.#id,
      this.#user_id,
      this.#timestamp,
      newKeySet,
      undefined,
    );

    this.#identity_version = 2;
    this.#signing_key_set = newKeySet;
    this.#signing_key = newKeyBundle;
    this.#public_key = newKey.publicKeyBase64;
    this.#hash = newIDHash;

    // ── Re-sign the core identity fields with the NEW key ─────────────────────
    // #signature is a claim "this key attests to {id, user_id, timestamp, hash}".
    // Once #hash changes above, the old signature (signed by the old key, over
    // the old hash) no longer describes the live record. Re-sign with newKey
    // so #signature stays a valid, current attestation — mirrors create()'s
    // canonicalPayload/signedFields pattern exactly.
    const canonicalPayload = JSON.stringify({
      id: this.#id,
      user_id: this.#user_id,
      timestamp: this.#timestamp,
      hash: newIDHash,
    });
    const majikSig = await MajikSignature.v1.sign(canonicalPayload, newKey, {
      contentType: "application/majikid",
      timestamp,
    });
    this.#signature = MajikUniversalID._buildIDSignature(majikSig.toJSON(), [
      "id",
      "user_id",
      "timestamp",
      "hash",
    ]);

    const publicProfile = MajikUniversalID._buildPublicProfile(user);

    // Rotation always invalidates the previous verification and removes the
    // old private-info envelope. Didit reverification will rebuild it under
    // the new key; do not create an envelope that the new key cannot decrypt.
    const didit = MajikUniversalID._buildEmptyDidit(
      IDTier.PENDING_REVERIFICATION,
    );
    didit.re_verification_required = true;
    didit.rejection_reason =
      options.reason === "compromised"
        ? "Signing key reported compromised; full reverification required."
        : "Signing key rotated; full reverification required.";

    this.#metadata = {
      ...this.#metadata,
      private: { encrypted: true },
      public: publicProfile,
      didit,
    };

    this.#user_ref = {
      ...this.#user_ref,
      identity_verified: false,
      phone_verified: false,
      last_synced_at: timestamp,
    };

    this._touch();

    return {
      newGeneration: {
        fingerprint: newKey.fingerprint,
        bundle_hash: bundleHash,
        kdf_version: (newKey.kdfVersion ?? 1) as 1 | 2,
        status: "active",
        activated_at: timestamp,
        reason: options.reason,
        authorized_via: authorizedVia,
        rotation_certificate: rotationCertificate,
      },
      rotationCertificate,
    };
  }

  /**
   * Rotate the identity when signing keys are managed by a native signer.
   *
   * This is the Rust/secure-keystore counterpart to rotateKey(): the caller
   * supplies only the replacement key's public bundle and a signer callback.
   * The callback is invoked once for the optional outgoing-key certificate
   * and once for the new identity attestation. Both returned signatures are
   * verified here against the public bundles before any state is mutated.
   *
   * When oldAccountId is omitted, the generation is marked as step-up
   * authorized. The server remains responsible for rotation cooldown/cap
   * policy before persisting the returned JSON.
   */
  async rotateKeyWithSigner(
    user: MajikUser,
    newKey: Omit<MajikKeyPublicBundle, "registered_at">,
    options: {
      reason: RotationReason;
      newAccountId: string;
      oldAccountId?: string;
      /** Optional full namespaced public key set for an extended replacement key. */
      keySet?: MUIDSigningKeyJSON;
      sign: (
        content: string,
        accountId: string,
        signingOptions: { contentType: string; timestamp: string },
      ) => Promise<MajikSignatureJSON>;
    },
  ): Promise<{
    newGeneration: Omit<KeyGenerationRecord, "id" | "muid_id">;
    rotationCertificate?: MajikSignatureJSON;
  }> {
    this._assertNotRestricted();
    assertDefined(user, "user");
    assertDefined(newKey, "newKey");
    assertDefined(options, "options");
    assertDefined(options.reason, "options.reason");
    assertNonEmptyString(options.newAccountId, "options.newAccountId");
    assertDefined(options.sign, "options.sign");

    if (user.id !== this.#user_id) {
      throw new MajikUniversalIDValidationError(
        "The supplied MajikUser does not own this Universal ID.",
        "user",
      );
    }
    const userValidation = user.validate();
    if (!userValidation.isValid) {
      throw new MajikUniversalIDValidationError(
        `Invalid MajikUser: ${userValidation.errors.join(", ")}`,
      );
    }

    if (
      !newKey.fingerprint ||
      !newKey.x25519_public_key ||
      !newKey.ed_public_key ||
      !newKey.ml_dsa_public_key ||
      !newKey.ml_kem_public_key ||
      (newKey.kdf_version !== 1 && newKey.kdf_version !== 2)
    ) {
      throw new MajikUniversalIDKeyError(
        "Replacement key is missing required public material or has an unsupported KDF version.",
      );
    }
    if (newKey.fingerprint === this.#signing_key.fingerprint) {
      throw new MajikUniversalIDValidationError(
        "New key is identical to the current bound key — nothing to rotate.",
        "newKey",
      );
    }

    const timestamp = now();
    const nextBundle: MajikKeyPublicBundle = {
      ...newKey,
      registered_at: timestamp,
    };
    const bundleHash = computeBundleHash(
      bundleToSigningKeyMaterial(nextBundle),
    );

    let rotationCertificate: MajikSignatureJSON | undefined;
    let authorizedVia: RotationAuthorizedVia = "step_up_auth";

    if (options.oldAccountId) {
      assertNonEmptyString(options.oldAccountId, "options.oldAccountId");
      const certificatePayload = JSON.stringify({
        new_fingerprint: nextBundle.fingerprint,
        timestamp,
      });
      const certificate = await options.sign(
        certificatePayload,
        options.oldAccountId,
        {
          contentType: "application/vnd.majikah.mjksig",
          timestamp,
        },
      );
      const certificateVerification = MajikSignature.v1.verify(
        certificatePayload,
        certificate,
        bundleToSignerKeys(this.#signing_key),
      );
      if (!certificateVerification.valid) {
        throw new MajikUniversalIDSigningError(
          "The outgoing key did not produce a valid rotation certificate" +
            (certificateVerification.reason
              ? `: ${certificateVerification.reason}`
              : ""),
        );
      }
      rotationCertificate = certificate;
      authorizedVia = "old_key_signature";
    }

    const nextKeySet = MajikUniversalID._buildKeySetFromLegacyBundle(
      nextBundle,
      options.keySet,
    );
    const newHash = computeMUIDIdentityHashV2(
      this.#id,
      this.#user_id,
      this.#timestamp,
      nextKeySet,
      undefined,
    );
    const canonicalPayload = JSON.stringify({
      id: this.#id,
      user_id: this.#user_id,
      timestamp: this.#timestamp,
      hash: newHash,
    });
    const newAttestation = await options.sign(
      canonicalPayload,
      options.newAccountId,
      { contentType: "application/majikid", timestamp },
    );
    const attestationVerification = MajikSignature.v1.verify(
      canonicalPayload,
      newAttestation,
      bundleToSignerKeys(nextBundle),
    );
    if (!attestationVerification.valid) {
      throw new MajikUniversalIDSigningError(
        "The replacement key did not produce a valid MUID attestation" +
          (attestationVerification.reason
            ? `: ${attestationVerification.reason}`
            : ""),
      );
    }

    // All signing and verification succeeds before mutating the domain model.
    this.#identity_version = 2;
    this.#signing_key_set = nextKeySet;
    this.#signing_key = nextBundle;
    this.#public_key = nextBundle.x25519_public_key;
    this.#hash = newHash;
    this.#signature = MajikUniversalID._buildIDSignature(newAttestation, [
      "id",
      "user_id",
      "timestamp",
      "hash",
    ]);

    const didit = MajikUniversalID._buildEmptyDidit(IDTier.PENDING_REVERIFICATION);
    didit.re_verification_required = true;
    didit.rejection_reason =
      options.reason === "compromised"
        ? "Signing key reported compromised; full reverification required."
        : "Signing key rotated; full reverification required.";

    this.#metadata = {
      ...this.#metadata,
      private: { encrypted: true },
      public: MajikUniversalID._buildPublicProfile(user),
      didit,
    };
    this.#user_ref = {
      ...MajikUniversalID._buildUserRef(user, timestamp),
      identity_verified: false,
      phone_verified: false,
    };
    this._touch();

    return {
      newGeneration: {
        fingerprint: nextBundle.fingerprint,
        bundle_hash: bundleHash,
        kdf_version: nextBundle.kdf_version,
        status: "active",
        activated_at: timestamp,
        reason: options.reason,
        authorized_via: authorizedVia,
        rotation_certificate: rotationCertificate,
      },
      rotationCertificate,
    };
  }

  // ═══════════════════════════════════════════
  // USER REF SYNC
  // ═══════════════════════════════════════════

    /**
   * Refresh the identity's synchronized user reference from a MajikUser.
   *
   * This updates account snapshot fields only; it does not change the bound
   * cryptographic keys or identity owner.
   *
   * @param user - Updated MajikUser with the same account ID as the identity.
   * @returns This instance, for fluent updates.
   * @throws {MajikUniversalIDImmutableError} If the identity is verified.
   * @throws {MajikUniversalIDValidationError} If the supplied user belongs to another account.
   */
  syncUserRef(user: MajikUser): this {
    this._assertMutable("user_ref");
    assertDefined(user, "user");

    if (user.id !== this.#user_id) {
      throw new MajikUniversalIDValidationError(
        `User ID mismatch: expected '${this.#user_id}', got '${user.id}'`,
        "user.id",
      );
    }

    this.#user_ref = MajikUniversalID._buildUserRef(user, now());
    this._touch();
    return this;
  }

    /**
   * Update the display name in the synchronized user reference and public profile.
   *
   * @param displayName - New non-empty display name.
   * @returns This instance, for fluent updates.
   * @throws {MajikUniversalIDImmutableError} If the identity is verified.
   * @throws {MajikUniversalIDValidationError} If the value is empty or invalid.
   */
  updateDisplayName(displayName: string): this {
    this._assertMutable("display_name");
    assertNonEmptyString(displayName, "displayName");
    this.#user_ref = { ...this.#user_ref, display_name: displayName };
    this.#metadata = {
      ...this.#metadata,
      public: { ...this.#metadata.public, display_name: displayName },
    };
    this._touch();
    return this;
  }

  // ═══════════════════════════════════════════
  // SETTINGS
  // ═══════════════════════════════════════════

    /**
   * Apply a partial update to the identity's settings.
   *
   * Only the supplied settings fields are changed; unspecified settings are
   * retained.
   *
   * @param updates - Partial notification, privacy, security, locale, or timezone settings.
   * @returns This instance, for fluent updates.
   * @throws {MajikUniversalIDImmutableError} If the identity is verified.
   */
  updateSettings(updates: Partial<MajikIDSettings>): this {
    this._assertMutable("settings");
    this.#settings = {
      ...this.#settings,
      ...updates,
      notification: {
        ...this.#settings.notification,
        ...(updates.notification ?? {}),
      },
      privacy: { ...this.#settings.privacy, ...(updates.privacy ?? {}) },
      security: { ...this.#settings.security, ...(updates.security ?? {}) },
    };
    this._touch();
    return this;
  }

  // ═══════════════════════════════════════════
  // CONSENT
  // ═══════════════════════════════════════════

    /**
   * Record a consent grant for a recipient and one or more data scopes.
   *
   * The grant is appended to the identity's consent history.
   *
   * @param grantedTo - Recipient or organization receiving the consent.
   * @param scopes - Data scopes covered by the grant; must not be empty.
   * @param expiresAt - Optional ISO 8601 expiry timestamp.
   * @returns This instance, for fluent updates.
   * @throws {MajikUniversalIDImmutableError} If the identity is verified.
   * @throws {MajikUniversalIDValidationError} If the recipient or scopes are invalid.
   */
  grantConsent(
    grantedTo: string,
    scopes: string[],
    expiresAt?: ISODateTime,
  ): this {
    this._assertMutable("consent");
    assertNonEmptyString(grantedTo, "grantedTo");
    if (!scopes?.length) {
      throw new MajikUniversalIDValidationError(
        "Consent scopes cannot be empty",
        "scopes",
      );
    }

    this.#metadata = {
      ...this.#metadata,
      consent_log: [
        ...(this.#metadata.consent_log ?? []),
        {
          consent_id: uuidv7(),
          granted_to: grantedTo,
          scopes,
          granted_at: now(),
          expires_at: expiresAt,
          is_active: true,
        } as ConsentEntry,
      ],
    };
    this._touch();
    return this;
  }

    /**
   * Revoke an active consent entry by its identifier.
   *
   * The existing consent record is retained and marked inactive for auditability.
   *
   * @param consentId - Identifier of the consent entry to revoke.
   * @returns This instance, for fluent updates.
   * @throws {MajikUniversalIDImmutableError} If the identity is verified.
   * @throws {MajikUniversalIDValidationError} If the consent entry does not exist.
   */
  revokeConsent(consentId: string): this {
    this._assertMutable("consent");
    assertNonEmptyString(consentId, "consentId");

    const log = this.#metadata.consent_log ?? [];
    if (!log.find((c) => c.consent_id === consentId)) {
      throw new MajikUniversalIDValidationError(
        `Consent record '${consentId}' not found`,
        "consentId",
      );
    }

    this.#metadata = {
      ...this.#metadata,
      consent_log: log.map((c) =>
        c.consent_id === consentId
          ? { ...c, is_active: false, revoked_at: now() }
          : c,
      ),
    };
    this._touch();
    return this;
  }

/**
 * Return the consent entries that are currently active.
 *
 * @returns A new array containing active consent entries.
 */
  getActiveConsents(): ConsentEntry[] {
    return (this.#metadata.consent_log ?? []).filter((c) => c.is_active);
  }

/**
 * Build a Majik Envelope recipient descriptor from this identity's bound public encryption key.
 *
 * @returns Recipient metadata suitable for envelope encryption.
 * @throws {MajikUniversalIDKeyError} If no usable ML-KEM public key is available.
 */
  buildMajikRecipient(): MajikRecipient {
    if (!this?.signingKey?.ml_kem_public_key?.trim())
      throw new MajikUniversalIDKeyNotFoundError(
        `A contact is required to build a MajikRecipient`,
      );

    const mlPubKey = base64ToUint8Array(this.signingKey.ml_kem_public_key);

    if (!mlPubKey) {
      throw new MajikUniversalIDKeyNotFoundError(
        `Recipient key "${this.signingKey.fingerprint}" has no ML-KEM public key. `,
      );
    }
    return {
      fingerprint: this.signingKey.fingerprint,
      mlKemPublicKey: mlPubKey,
    };
  }

/**
 * Build the expected-signer descriptor for signature verification against this identity's bound signing keys.
 *
 * @returns Expected signer metadata suitable for Majik Signature verification.
 */
  buildExpectedSigner(): ExpectedSigner {
    if (
      !this.signingKey?.ed_public_key?.trim() ||
      !this.signingKey?.ml_dsa_public_key?.trim() ||
      !this.signingKey?.fingerprint?.trim()
    ) {
      throw new Error(`Invalid Keys. Cannot export to Expected Signer.`);
    }

    return {
      edPublicKey: this.signingKey.ed_public_key,
      mlDsaPublicKey: this.signingKey.ml_dsa_public_key,
      signerId: this.signingKey.fingerprint,
    };
  }

  // ═══════════════════════════════════════════
  // PUBLIC VIEWS
  // ═══════════════════════════════════════════

    /**
   * Build a public-safe projection of this identity.
   *
   * The result omits private personal information and internal signature/audit
   * material. Applications must still apply their own field-level disclosure
   * and authorization policies before publishing the projection.
   *
   * @returns A public identity view suitable for controlled profile display.
   */
  toPublicView(): MajikIDPublicView {
    return {
      id: this.#id,
      public_key: this.#public_key,
      hash: this.#hash,
      timestamp: this.#timestamp,
      public_profile: { ...this.#metadata.public },
      tier: this.tier,
      status: this.status,
      display_name: this.#user_ref.display_name,
      ...(this.#signing_key_set
        ? {
            signing_key_set: {
              ...this.#signing_key_set,
              keys: this.#signing_key_set.keys.map((entry) => ({ ...entry })),
            },
          }
        : {}),
      signing_key: {
        fingerprint: this.#signing_key.fingerprint,
        ed_public_key: this.#signing_key.ed_public_key,
        ml_kem_public_key: this.#signing_key.ml_kem_public_key,
        ml_dsa_public_key: this.#signing_key.ml_dsa_public_key,
        registered_at: this.#signing_key.registered_at,
      },
      verification_stages: MajikUniversalID._buildVerificationStagesMap(
        this.#metadata.didit.completed_stages,
      ),
      user_id: this.#user_id,
      username: this.#username,
    };
  }

  // ═══════════════════════════════════════════
  // VALIDATION
  // ═══════════════════════════════════════════

/**
 * Run structural, state, key-binding, integrity-hash, and v2 hybrid-attestation checks on this in-memory identity.
 *
 * @returns A result containing validity, errors, and warnings. This does not contact a server or establish account authorization.
 */
  validate(): UniversalIDValidationResult {
    const errors: string[] = [];
    const warnings: string[] = [];

    if (!this.#id) errors.push("id is missing");
    if (!this.#user_id) errors.push("user_id is missing");
    if (!this.#account_id) errors.push("account_id is missing");
    if (!this.#public_key) errors.push("public_key is missing");
    if (!this.#hash) errors.push("hash is missing");
    if (!this.#timestamp) errors.push("timestamp is missing");

    if (!verifyIDHash(this.toJSON())) {
      errors.push(
        "integrity hash mismatch — hash does not match identity coordinates, " +
          "namespaced public keys and encrypted private-info commitment.",
      );
    }
    if (this.#identity_version === 2 && !this.verifyIdentityAttestation()) {
      errors.push("identity attestation is invalid or does not match the active key set");
    }

    if (!this.#signing_key?.fingerprint) {
      errors.push("signing_key is missing or invalid");
    } else {
      if (!this.#signing_key.ed_public_key)
        errors.push("signing_key.ed_public_key is missing");
      if (!this.#signing_key.ml_dsa_public_key)
        errors.push("signing_key.ml_dsa_public_key is missing");
      if (!this.#signing_key.ml_kem_public_key)
        errors.push("signing_key.ml_kem_public_key is missing");
      if (!this.#signing_key.x25519_public_key)
        errors.push("signing_key.x25519_public_key is missing");
      if (this.#public_key !== this.#signing_key.x25519_public_key) {
        errors.push("public_key does not match signing_key.x25519_public_key");
      }
    }

    const envelopeRequired = this.tier !== IDTier.PENDING_REVERIFICATION;

    if (envelopeRequired && !this.#metadata.private?.envelope) {
      errors.push("private info is missing encryption envelope");
    } else if (!envelopeRequired && this.#metadata.private?.envelope) {
      warnings.push(
        "private info envelope is present but tier is PENDING_REVERIFICATION — unexpected state",
      );
    }

    if (envelopeRequired && !this.isPrivateDecrypted) {
      warnings.push(
        "private info is encrypted and not yet decrypted in this session — " +
          "call decryptPrivate(key) to access it",
      );
    }

    if (!this.isMutable) {
      if (!this.verifiedAt) {
        warnings.push("identity is verified but has no verified_at timestamp");
      }
      if (this.#metadata.didit.re_verification_required) {
        warnings.push(
          "re_verification_required is set — call revokeVerification() when the 30-day lock expires",
        );
        if (this.isVerificationLocked) {
          warnings.push(
            `verification lock active — ${this.verificationLockDaysRemaining} day(s) remaining`,
          );
        }
      }
    }

    return { is_valid: errors.length === 0, errors, warnings };
  }

  // ═══════════════════════════════════════════
  // PRIVATE HELPERS
  // ═══════════════════════════════════════════


  private static _isCorePublicKey(namespace: KeyId): boolean {
    return (
      namespace === KeyId.X25519 ||
      namespace === KeyId.ED25519 ||
      namespace === KeyId.ML_KEM_768 ||
      namespace === KeyId.ML_DSA_87
    );
  }

  private _getCanonicalSigningKeySet(): MUIDSigningKeyJSON {
    if (this.#identity_version === 2) {
      if (!this.#signing_key_set) {
        throw new MajikUniversalIDIntegrityError(
          "MUID v2 identity is missing its namespaced signing-key set.",
        );
      }
      return {
        ...this.#signing_key_set,
        keys: this.#signing_key_set.keys.map((entry) => ({ ...entry })),
      };
    }
    return MajikUniversalID._buildKeySetFromLegacyBundle(this.#signing_key);
  }

  private _assertPublicKeyMutationKey(key: MajikKey): void {
    assertDefined(key, "key");
    if (key.isLocked) {
      throw new MajikUniversalIDKeyError(
        "The currently bound MajikKey must be unlocked to mutate public keys.",
      );
    }
    this._assertBoundKey(key.fingerprint);

    const expectedKeys: Array<[KeyId, string]> = [
      [KeyId.X25519, this.#signing_key.x25519_public_key],
      [KeyId.ED25519, this.#signing_key.ed_public_key],
      [KeyId.ML_KEM_768, this.#signing_key.ml_kem_public_key],
      [KeyId.ML_DSA_87, this.#signing_key.ml_dsa_public_key],
    ];

    for (const [namespace, expected] of expectedKeys) {
      try {
        if (
          !key.hasKey(namespace) ||
          bytesToBase64(key.getPublicKey(namespace)) !== expected
        ) {
          throw new MajikUniversalIDKeyError(
            `MajikKey public material for "${namespace}" does not match this identity's bound key bundle.`,
          );
        }
      } catch (error) {
        if (error instanceof MajikUniversalIDKeyError) throw error;
        throw new MajikUniversalIDKeyError(
          `MajikKey cannot provide the bound core public key "${namespace}".`,
          error,
        );
      }
    }
  }

  private _encodeManagedPublicKey(
    key: MajikKey,
    namespace: KeyId,
    publicKey?: Uint8Array,
  ): Base64 {
    const namespaceValues = new Set<string>(Object.values(KeyId));
    const definition = namespaceValues.has(namespace)
      ? getAlgorithm(namespace)
      : undefined;

    if (
      !definition ||
      !definition.implemented ||
      definition.kind === "derived" ||
      (definition.status !== "stable" &&
        definition.status !== "experimental")
    ) {
      throw new MajikUniversalIDKeyError(
        `Majik Key namespace "${namespace}" is not an enabled stored-key algorithm.`,
      );
    }

    let rawPublicKey: Uint8Array;
    try {
      rawPublicKey = publicKey ?? key.getPublicKey(namespace);
    } catch (error) {
      throw new MajikUniversalIDKeyError(
        `MajikKey does not contain a public key for "${namespace}". Supply raw public-key bytes or add the key to MajikKey first.`,
        error,
      );
    }

    if (
      !(rawPublicKey instanceof Uint8Array) ||
      rawPublicKey.byteLength === 0 ||
      rawPublicKey.byteLength > MAX_MUID_PUBLIC_KEY_BYTES
    ) {
      throw new MajikUniversalIDKeyError(
        "Public key must be a non-empty Uint8Array within the MUID public-key size limit.",
      );
    }

    return bytesToBase64(Uint8Array.from(rawPublicKey));
  }

  private async _applyPublicKeySetMutation(
    key: MajikKey,
    current: MUIDSigningKeyJSON,
    keys: MUIDPublicKeyEntryJSON[],
  ): Promise<void> {
    if (
      !Number.isSafeInteger(current.keysVersion) ||
      current.keysVersion >= 0xffffffff
    ) {
      throw new MajikUniversalIDKeyError(
        "MUID keysVersion cannot be incremented beyond the supported uint32 range.",
      );
    }

    const candidate: MUIDSigningKeyJSON = {
      ...current,
      keysVersion: current.keysVersion + 1,
      keys,
    };

    let nextKeySet: MUIDSigningKeyJSON;
    try {
      const normalized = signingKeyToCBOR(candidate);
      nextKeySet = {
        ...candidate,
        keys: normalized.keys.map((entry) => ({
          id: entry.id,
          publicKey: bytesToBase64(entry.publicKey),
        })),
      };
    } catch (error) {
      throw new MajikUniversalIDKeyError(
        "The proposed MUID public-key set is invalid.",
        error,
      );
    }

    const newHash = computeMUIDIdentityHashV2(
      this.#id,
      this.#user_id,
      this.#timestamp,
      nextKeySet,
      this.#metadata.private.envelope as MUIDPrivateInfoEnvelopeJSON | undefined,
    );
    const signedAt = now();
    const canonicalPayload = JSON.stringify({
      id: this.#id,
      user_id: this.#user_id,
      timestamp: this.#timestamp,
      hash: newHash,
    });

    let attestation: MajikSignatureJSON;
    try {
      const signed = await MajikSignature.v1.sign(canonicalPayload, key, {
        contentType: "application/majikid",
        timestamp: signedAt,
      });
      attestation = signed.toJSON();
      const verification = MajikSignature.v1.verify(
        canonicalPayload,
        attestation,
        bundleToSignerKeys(this.#signing_key),
      );
      if (!verification.valid) {
        throw new MajikUniversalIDSigningError(
          "The updated identity key set was not signed by its currently bound key.",
          verification.reason,
        );
      }
    } catch (error) {
      if (error instanceof MajikUniversalIDSigningError) throw error;
      throw new MajikUniversalIDSigningError(
        "Failed to sign the updated MUID public-key set.",
        error,
      );
    }

    // The state transition is atomic: no identity fields change until the
    // candidate key set and its current-key hybrid attestation are verified.
    this.#identity_version = 2;
    this.#signing_key_set = nextKeySet;
    this.#hash = newHash;
    this.#signature = MajikUniversalID._buildIDSignature(attestation, [
      "id",
      "user_id",
      "timestamp",
      "hash",
    ]);
    this._touch();
  }

  private _touch(): void {
    this.#last_update = now();
  }

  private _assertNotRestricted(): void {
    if (this.isRestricted) {
      throw new MajikUniversalIDRestrictedError(
        this.#user_ref.restricted_until,
      );
    }
  }

  private _assertMutable(field?: string): void {
    if (!this.isMutable) {
      throw new MajikUniversalIDImmutableError(
        this.#metadata.didit.tier,
        field,
      );
    }
  }

  private _assertBoundKey(fingerprint: string): void {
    if (fingerprint !== this.#signing_key.fingerprint) {
      throw new MajikUniversalIDKeyNotFoundError(fingerprint);
    }
  }

  /**
   * Deep copy metadata while preserving the envelope structure and rehydrated
   * value correctly. Never uses JSON.parse/stringify on the whole metadata
   * object to avoid accidental loss of envelope references or rehydrated state.
   */
  private _deepCopyMetadata(m: MajikIDMetadata): MajikIDMetadata {
    return {
      schema_version: m.schema_version,
      public: JSON.parse(JSON.stringify(m.public)),
      private: {
        encrypted: true as const,
        envelope: m.private.envelope, // envelope is a plain JSON object — reference is fine
        rehydrated: m.private.rehydrated
          ? { ...m.private.rehydrated } // shallow copy — all fields are primitives or plain objects
          : undefined,
      },
      didit: JSON.parse(JSON.stringify(m.didit)),
      custom_claims: m.custom_claims
        ? JSON.parse(JSON.stringify(m.custom_claims))
        : undefined,
      consent_log: m.consent_log
        ? JSON.parse(JSON.stringify(m.consent_log))
        : undefined,
    };
  }

  /**
   * Serialize metadata for toJSON() — identical to _deepCopyMetadata but
   * ALWAYS omits the `rehydrated` field. This is the enforcement point:
   * decrypted private info NEVER leaves the class boundary via serialization.
   */
  private _serializeMetadata(): MajikIDMetadata {
    return {
      schema_version: this.#metadata.schema_version,
      public: JSON.parse(JSON.stringify(this.#metadata.public)),
      private: {
        encrypted: true as const,
        envelope: this.#metadata.private.envelope,
        // rehydrated intentionally omitted — never serialized
      },
      didit: JSON.parse(JSON.stringify(this.#metadata.didit)),
      custom_claims: this.#metadata.custom_claims
        ? JSON.parse(JSON.stringify(this.#metadata.custom_claims))
        : undefined,
      consent_log: this.#metadata.consent_log
        ? JSON.parse(JSON.stringify(this.#metadata.consent_log))
        : undefined,
    };
  }

  /**
   * Core envelope decryption — decrypt and parse the stored PrivatePersonalInfo.
   * Throws on any failure. Callers decide how to handle errors.
   *
   * @throws MajikUniversalIDPrivateInfoNotYetAvailableError if no envelope is present —
   *         i.e. tier is PENDING_REVERIFICATION and private info hasn't been
   *         rebuilt yet after a key rotation.
   */
  private async _decryptEnvelope(key: MajikKey): Promise<PrivatePersonalInfo> {
    const envelopeJSON = this.#metadata.private.envelope;
    if (!envelopeJSON) {
      throw new MajikUniversalIDPrivateInfoNotYetAvailableError();
    }

    return decryptPrivateInfo(envelopeJSON, key);
  }

  /**
   * Called by fromJSON() when a key is provided.
   * Never throws — all failures are silently swallowed.
   */
  private async _tryDecryptPrivateSilently(key: MajikKey): Promise<void> {
    try {
      if (key.isLocked) return;
      if (key.fingerprint !== this.#signing_key.fingerprint) return;

      const decrypted = await this._decryptEnvelope(key);
      this.#metadata = {
        ...this.#metadata,
        private: { ...this.#metadata.private, rehydrated: decrypted },
      };
    } catch {
      // Silent — private info stays encrypted-only in this session
    }
  }

  private _computeUserSyncActions(
    result: DiditMapperResult,
    previousTier: IDTier,
  ): UserSyncAction[] {
    const actions: UserSyncAction[] = [];
    const didit = result.verification;

    if (result.updated_stages.includes(DiditStage.PHONE_VERIFICATION)) {
      actions.push(
        didit.phone_verification?.otp_verified
          ? "verifyPhone"
          : "unverifyPhone",
      );
    }
    if (result.all_stages_passed && previousTier !== IDTier.TRUSTED) {
      actions.push("verifyIdentity");
    }
    if (!result.all_stages_passed && previousTier === IDTier.TRUSTED) {
      actions.push("unverifyIdentity");
    }
    if (
      didit.status === IDStatus.REVOKED ||
      didit.status === IDStatus.SUSPENDED
    ) {
      actions.push("restrict");
    }

    return actions;
  }

  private _applyUserRefSync(result: DiditMapperResult): void {
    const didit = result.verification;
    this.#user_ref = {
      ...this.#user_ref,
      phone_verified:
        didit.phone_verification?.otp_verified ?? this.#user_ref.phone_verified,
      identity_verified: result.all_stages_passed,
      last_synced_at: now(),
    };
  }

  // ═══════════════════════════════════════════
  // STATIC BUILDERS (private)
  // ═══════════════════════════════════════════

  private static _buildKeyBundle(
    key: MajikKey,
    registeredAt: ISODateTime,
  ): MajikKeyPublicBundle {
    if (!key.hasKeys([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
      KeyId.ML_KEM_768,
    ])) {
      throw new MajikUniversalIDKeyError(
        "MajikKey is missing required public key material (Ed25519, ML-DSA-87, or ML-KEM-768). " +
          "Ensure the required keys are present in the account registry.",
      );
    }

    return {
      fingerprint: key.fingerprint,
      x25519_public_key: key.publicKeyBase64,
      ed_public_key: bytesToBase64(key.getPublicKey(KeyId.ED25519)),
      ml_dsa_public_key: bytesToBase64(key.getPublicKey(KeyId.ML_DSA_87)),
      ml_kem_public_key: bytesToBase64(key.getPublicKey(KeyId.ML_KEM_768)),
      kdf_version: (key.kdfVersion ?? 1) as 1 | 2,
      registered_at: registeredAt,
    };
  }

  private static _buildKeySet(key: MajikKey): MUIDSigningKeyJSON {
    const keys = key
      .availableKeys()
      .filter((id) => getAlgorithm(id)?.kind !== "derived")
      .map((id) => ({
        id,
        publicKey: bytesToBase64(key.getPublicKey(id)),
      }));

    const keySet: MUIDSigningKeyJSON = {
      version: 1,
      fingerprint: key.fingerprint,
      keysVersion: MUID_KEY_SET_VERSION,
      keys,
    };

    // Reuse the protocol validator for core-key presence, key lengths,
    // duplicate detection and canonical key ordering.
    const normalized = signingKeyToCBOR(keySet);
    return {
      ...keySet,
      keys: normalized.keys.map((entry) => ({
        id: entry.id,
        publicKey: bytesToBase64(entry.publicKey),
      })),
    };
  }

  private static _buildKeySetFromLegacyBundle(
    bundle: MajikKeyPublicBundle,
    extended?: MUIDSigningKeyJSON,
  ): MUIDSigningKeyJSON {
    const coreKeys: MUIDPublicKeyEntryJSON[] = [
      { id: KeyId.X25519, publicKey: bundle.x25519_public_key },
      { id: KeyId.ED25519, publicKey: bundle.ed_public_key },
      { id: KeyId.ML_KEM_768, publicKey: bundle.ml_kem_public_key },
      { id: KeyId.ML_DSA_87, publicKey: bundle.ml_dsa_public_key },
    ];

    const keySet: MUIDSigningKeyJSON = extended
      ? {
          ...extended,
          keys: extended.keys.map((entry) => ({ ...entry })),
        }
      : {
          version: 1,
          fingerprint: bundle.fingerprint,
          keysVersion: MUID_KEY_SET_VERSION,
          keys: coreKeys,
        };

    if (keySet.fingerprint !== bundle.fingerprint) {
      throw new MajikUniversalIDKeyError(
        "Replacement key-set fingerprint does not match the replacement key bundle.",
      );
    }

    const normalized = signingKeyToCBOR(keySet);
    const normalizedKeys = normalized.keys.map((entry) => ({
      id: entry.id,
      publicKey: bytesToBase64(entry.publicKey),
    }));
    for (const core of coreKeys) {
      const found = normalizedKeys.find((entry) => entry.id === core.id);
      if (!found || found.publicKey !== core.publicKey) {
        throw new MajikUniversalIDKeyError(
          "Replacement key-set core material does not match signing_key." +
            " Mismatch: " + core.id,
        );
      }
    }

    return {
      ...keySet,
      keys: normalizedKeys,
    };
  }

  private static _verifyIdentityAttestation(
    data: MajikUniversalIDJSON,
  ): boolean {
    const keySet = data.signing_key_set;
    if (!keySet || data.identity_version !== 2) return false;

    try {
      const normalized = signingKeyToCBOR(keySet);
      const edKey = normalized.keys.find((entry) => entry.id === "classic:ed25519");
      const mlDsaKey = normalized.keys.find((entry) => entry.id === "pq:ml-dsa-87");
      if (!edKey || !mlDsaKey) return false;

      const compactSource = base64ToObject<MajikSignatureJSON>(
        data.signature.serialized_envelope,
      );

      // The legacy-shaped signature projection and embedded envelope must
      // agree before the cryptographic verification result is trusted.
      if (
        compactSource.signerId !== keySet.fingerprint ||
        compactSource.signerEdPublicKey !== bytesToBase64(edKey.publicKey) ||
        compactSource.signerMlDsaPublicKey !== bytesToBase64(mlDsaKey.publicKey) ||
        data.signature.algorithm !== SignatureAlgorithm.HYBRID_ED25519_ML_DSA_87 ||
        JSON.stringify(data.signature.signed_fields) !==
          JSON.stringify(["id", "user_id", "timestamp", "hash"]) ||
        data.signature.signed_at !== compactSource.timestamp ||
        data.signature.signer_fingerprint !== compactSource.signerId ||
        data.signature.signer_ed_public_key !== compactSource.signerEdPublicKey ||
        data.signature.signer_ml_dsa_public_key !== compactSource.signerMlDsaPublicKey ||
        data.signature.content_hash !== compactSource.contentHash ||
        data.signature.ed_signature !== compactSource.edSignature ||
        data.signature.ml_dsa_signature !== compactSource.mlDsaSignature
      ) {
        return false;
      }

      const canonicalPayload = JSON.stringify({
        id: data.id,
        user_id: data.user_id,
        timestamp: data.timestamp,
        hash: data.hash,
      });

      return MajikSignature.v1.verify(canonicalPayload, compactSource, {
        signerId: keySet.fingerprint,
        edPublicKey: edKey.publicKey,
        mlDsaPublicKey: mlDsaKey.publicKey,
      }).valid;
    } catch {
      return false;
    }
  }

  private static _buildUserRef(
    user: MajikUser,
    syncedAt: ISODateTime,
  ): MajikUserRef {
    return {
      user_id: user.id,
      email: user.email,
      display_name: user.displayName,
      user_hash: user.hash,
      is_restricted: user.isCurrentlyRestricted?.() ?? false,
      restricted_until: (
        user.settings.system as any
      ).restrictedUntil?.toISOString?.(),
      email_verified: user.isEmailVerified,
      phone_verified: user.isPhoneVerified,
      identity_verified: user.isIdentityVerified,
      last_synced_at: syncedAt,
    };
  }

  private static _buildPublicProfile(user: MajikUser): PublicProfile {
    const meta = user.metadata;
    return {
      display_name: user.displayName,
      avatar_url: meta.picture,
      bio: meta.bio,
      preferred_language: (meta.language ?? "en") as any,
      location_label: meta.address
        ? [meta.address.city, meta.address.country_code ?? meta.address.country]
            .filter(Boolean)
            .join(", ")
        : undefined,
      social_handles: (meta.social_links ?? {}) as any,
    };
  }

  /**
   * Build the raw plaintext PrivatePersonalInfo from a MajikUser.
   * Used ONLY within create() immediately before _encryptPrivateInfo().
   * The result is NEVER stored directly.
   */
  private static _buildRawPrivateInfo(user: MajikUser): PrivatePersonalInfo {
    const meta = user.metadata;
    const name = meta.name;

    const address = meta.address
      ? ({
          line1: [meta.address.building, meta.address.street]
            .filter(Boolean)
            .join(", "),
          barangay: meta.address.area,
          city: meta.address.city ?? "",
          state_province: meta.address.region,
          postal_code: meta.address.zip ?? "",
          country: (meta.address.country_code ??
            meta.address.country ??
            "") as CountryCode,
        } as PostalAddress)
      : undefined;

    return {
      legal_first_name: name?.first_name ?? "",
      legal_middle_name: name?.middle_name,
      legal_last_name: name?.last_name ?? "",
      legal_name_suffix: name?.suffix,
      date_of_birth: (meta.birthdate ?? "") as YYYYMMDD,
      nationality: "" as CountryCode, // populated later from Didit Stage 1
      gender: normalizeGender(meta.gender ?? ""),
      primary_email: user.email,
      primary_phone: normalizeToE164(meta.phone ?? ""),
      home_address: address,
    };
  }

  /**
   * Encrypt a PrivatePersonalInfo value with the bound key's ML-KEM-768 public key.
   * Returns an EncryptedPrivateInfo WITHOUT the rehydrated field.
   * Throws MajikUniversalIDPrivateInfoEncryptionError on failure.
   */
  private static async _encryptPrivateInfo(
    info: PrivatePersonalInfo,
    key: MajikKey,
    kemKeyId: KeyId = KeyId.ML_KEM_768,
  ): Promise<EncryptedPrivateInfo> {
    try {
      const envelope = await encryptPrivateInfoV1(
        info,
        key,
        kemKeyId,
      );
      return {
        encrypted: true,
        envelope,
      };
    } catch (err) {
      if (err instanceof MajikUniversalIDPrivateInfoEncryptionError) throw err;
      throw new MajikUniversalIDPrivateInfoEncryptionError(
        "Failed to encrypt private personal info using MJKMSG V1",
        err,
      );
    }
  }

  private static _buildEmptyDidit(
    tier: IDTier = IDTier.UNVERIFIED,
  ): DiditVerification {
    return {
      verification_id: uuidv7(),
      didit_reference_id: "",
      tier: tier,
      status: IDStatus.PENDING_VERIFICATION,
      session: {
        session_id: "",
        initiated_at: now(),
        ip_address: "",
        location: {
          ip_address: "",
          ip_version: 4,
          country_code: "",
          country_name: "",
        },
        device: {
          device_id: uuidv7(),
          device_type: "unknown" as any,
          os_name: "",
          os_version: "",
          user_agent: "",
          language: "en",
          timezone: "UTC",
        },
        provider: "didit" as any,
      },
      all_stages_passed: false,
      completed_stages: [],
      re_verification_required: false,
    };
  }

  private static _buildSettings(
    user: MajikUser,
    options: CreateUniversalIDOptions,
  ): MajikIDSettings {
    const meta = user.metadata;
    return {
      notification: {
        channels: user.settings.notifications
          ? [NotificationChannel.EMAIL, NotificationChannel.PUSH]
          : [],
        security_alerts: true,
        login_notifications: true,
        verification_updates: true,
        marketing: false,
      },
      privacy: {
        profile_visibility: VisibilityScope.PRIVATE,
        share_with_partners: false,
        allow_analytics: false,
        data_portability_enabled: true,
      },
      security: {
        two_factor_enabled: false,
        login_session_timeout_minutes: 60,
        trusted_devices: [],
      },
      locale:
        options.locale ?? (meta.language ? `${meta.language}-PH` : "en-PH"),
      timezone: meta.timezone ?? "Asia/Manila",
    };
  }

  private static _buildIDSignature(
    json: MajikSignatureJSON,
    signedFields: string[],
  ): MajikIDSignature {
    return {
      algorithm: SignatureAlgorithm.HYBRID_ED25519_ML_DSA_87,
      signer_fingerprint: json.signerId,
      signer_ed_public_key: json.signerEdPublicKey,
      signer_ml_dsa_public_key: json.signerMlDsaPublicKey,
      content_hash: json.contentHash,
      ed_signature: json.edSignature,
      ml_dsa_signature: json.mlDsaSignature,
      signed_fields: signedFields,
      signed_at: json.timestamp,
      serialized_envelope: btoa(JSON.stringify(json)),
    };
  }

  /**
   * Derives a complete Record<DiditStage, boolean> from a completed_stages array.
   * Every DiditStage key is always present so consumers can iterate without
   * needing to know the full enum set.
   */
  private static _buildVerificationStagesMap(
    completedStages: DiditStage[],
  ): Record<DiditStage, boolean> {
    return {
      [DiditStage.ID_VERIFICATION]: completedStages.includes(
        DiditStage.ID_VERIFICATION,
      ),
      [DiditStage.LIVENESS]: completedStages.includes(DiditStage.LIVENESS),
      [DiditStage.FACE_MATCH]: completedStages.includes(DiditStage.FACE_MATCH),
      [DiditStage.PHONE_VERIFICATION]: completedStages.includes(
        DiditStage.PHONE_VERIFICATION,
      ),
      [DiditStage.IP_ANALYSIS]: completedStages.includes(
        DiditStage.IP_ANALYSIS,
      ),
    };
  }

  private static _validateJSON(
    data: unknown,
  ): asserts data is MajikUniversalIDJSON {
    assertSafeJSONInput(data, "MajikUniversalID JSON");
    const d = data as Record<string, unknown>;

    const asRecord = (value: unknown, path: string): Record<string, unknown> => {
      if (
        value === null ||
        typeof value !== "object" ||
        Array.isArray(value) ||
        (Object.getPrototypeOf(value) !== Object.prototype &&
          Object.getPrototypeOf(value) !== null)
      ) {
        throw new MajikUniversalIDDeserializationError(
          path + " must be a plain object.",
        );
      }
      return value as Record<string, unknown>;
    };

    const text = (value: unknown, path: string, max = MAX_MUID_IDENTITY_FIELD_CHARS): string => {
      if (
        typeof value !== "string" ||
        value.length === 0 ||
        value.length > max ||
        /[\u0000-\u001f\u007f]/.test(value)
      ) {
        throw new MajikUniversalIDDeserializationError(
          path + " must be a non-empty bounded string without control characters.",
        );
      }
      return value;
    };

    const bytes = (value: unknown, path: string, expected: number): Uint8Array => {
      if (typeof value !== "string" || value.length !== Math.ceil(expected / 3) * 4) {
        throw new MajikUniversalIDDeserializationError(
          path + " must be canonical Base64 for " + expected + " bytes.",
        );
      }
      let decoded: Uint8Array;
      try {
        decoded = base64ToBytes(value);
      } catch (error) {
        throw new MajikUniversalIDDeserializationError(
          path + " is not valid Base64.",
          error,
        );
      }
      if (decoded.byteLength !== expected || bytesToBase64(decoded) !== value) {
        throw new MajikUniversalIDDeserializationError(
          path + " must be canonical Base64 for " + expected + " bytes.",
        );
      }
      return decoded;
    };

    const timestamp = (value: unknown, path: string): string => {
      const result = text(value, path, 64);
      if (
        !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(result) ||
        Number.isNaN(Date.parse(result))
      ) {
        throw new MajikUniversalIDDeserializationError(
          path + " must be a valid ISO 8601 timestamp.",
        );
      }
      return result;
    };

    text(d.id, "id");
    text(d.user_id, "user_id");
    text(d.account_id, "account_id");
    if (d.username !== null && d.username !== undefined) {
      text(d.username, "username", 256);
    }
    if (
      typeof d.hash !== "string" ||
      d.hash.length === 0 ||
      d.hash.length > 128
    ) {
      throw new MajikUniversalIDDeserializationError(
        "hash must be a non-empty string no longer than 128 characters.",
      );
    }
    timestamp(d.timestamp, "timestamp");
    timestamp(d.last_update, "last_update");

    const signingKey = asRecord(d.signing_key, "signing_key");
    bytes(signingKey.fingerprint, "signing_key.fingerprint", MUID_FINGERPRINT_BYTES);
    bytes(signingKey.x25519_public_key, "signing_key.x25519_public_key", MUID_X25519_PUBLIC_KEY_BYTES);
    bytes(signingKey.ed_public_key, "signing_key.ed_public_key", MUID_ED25519_PUBLIC_KEY_BYTES);
    bytes(signingKey.ml_kem_public_key, "signing_key.ml_kem_public_key", 1184);
    bytes(signingKey.ml_dsa_public_key, "signing_key.ml_dsa_public_key", MUID_ML_DSA_87_PUBLIC_KEY_BYTES);
    if (
      signingKey.kdf_version !== 1 &&
      signingKey.kdf_version !== 2
    ) {
      throw new MajikUniversalIDDeserializationError(
        "signing_key.kdf_version must be 1 or 2.",
      );
    }
    timestamp(signingKey.registered_at, "signing_key.registered_at");

    bytes(d.public_key, "public_key", MUID_X25519_PUBLIC_KEY_BYTES);
    if (d.public_key !== signingKey.x25519_public_key) {
      throw new MajikUniversalIDDeserializationError(
        "public_key must match signing_key.x25519_public_key.",
      );
    }
    const derivedFingerprint = bytesToBase64(
      sha256(base64ToBytes(signingKey.x25519_public_key as string)),
    );
    if (derivedFingerprint !== signingKey.fingerprint) {
      throw new MajikUniversalIDDeserializationError(
        "signing_key.fingerprint must be the SHA-256 fingerprint of signing_key.x25519_public_key.",
      );
    }

    const meta = asRecord(d.metadata, "metadata");
    const privateInfo = asRecord(meta.private, "metadata.private");
    if (privateInfo.encrypted !== true) {
      throw new MajikUniversalIDDeserializationError(
        "metadata.private must be encrypted; plaintext private info is never accepted.",
      );
    }
    if (privateInfo.rehydrated !== undefined) {
      throw new MajikUniversalIDDeserializationError(
        "metadata.private.rehydrated is in-memory only and must not be supplied to fromJSON().",
      );
    }
    for (const key of Object.keys(privateInfo)) {
      if (!["encrypted", "envelope", "rehydrated"].includes(key)) {
        throw new MajikUniversalIDDeserializationError(
          "metadata.private contains an unsupported field: " + key,
        );
      }
    }

    const didit = meta.didit === undefined
      ? undefined
      : asRecord(meta.didit, "metadata.didit");
    const diditTier = didit?.tier;
    const envelopeRequired = diditTier !== IDTier.PENDING_REVERIFICATION;
    if (
      envelopeRequired &&
      (privateInfo.envelope === null ||
        typeof privateInfo.envelope !== "object" ||
        Array.isArray(privateInfo.envelope))
    ) {
      throw new MajikUniversalIDDeserializationError(
        "metadata.private.envelope is missing. It is required for every tier except PENDING_REVERIFICATION.",
      );
    }
    if (!envelopeRequired && privateInfo.envelope !== undefined) {
      throw new MajikUniversalIDDeserializationError(
        "metadata.private.envelope must be absent while tier is PENDING_REVERIFICATION.",
      );
    }
    if (privateInfo.envelope !== undefined) {
      const envelope = asRecord(privateInfo.envelope, "metadata.private.envelope");
      if (envelope.plaintext !== undefined) {
        throw new MajikUniversalIDDeserializationError(
          "metadata.private.envelope.plaintext is forbidden; only encrypted envelope data may be persisted.",
        );
      }
      try {
        if (isMJKMSGV1PrivateInfo(envelope)) {
          const parsed = parseMJKMSGV1PrivateInfo(envelope);
          const identityVersion = d.identity_version ?? 1;
          const keySet = d.identity_version === 2
            ? d.signing_key_set as MUIDSigningKeyJSON | undefined
            : undefined;
          // Legacy identity-v1 JSON has only the fixed ML-KEM-768 key bundle.
          // Identity-v2 records resolve the selected KEM from the signed key registry.
          const selectedKem = keySet?.keys.find((entry) => entry.id === parsed.kemKeyId);
          const legacyKemPublicKey =
            !keySet &&
            parsed.kemKeyId === KeyId.ML_KEM_768 &&
            typeof signingKey.ml_kem_public_key === "string"
              ? signingKey.ml_kem_public_key
              : undefined;
          const kemPublicKey = selectedKem?.publicKey ?? legacyKemPublicKey;
          const expectedKemFingerprint = kemPublicKey
            ? computeMJKMSGV1KemPublicKeyFingerprint({
                publicKey: base64ToBytes(kemPublicKey),
                keyId: parsed.kemKeyId,
                suiteId: parsed.suiteId,
              })
            : undefined;
          const boundRecipient = expectedKemFingerprint !== undefined &&
            parsed.data.recipients.some((recipient) =>
              recipient.identityFingerprint === signingKey.fingerprint &&
              recipient.identityPublicKey === signingKey.x25519_public_key &&
              bytesToBase64(recipient.keyAgreementPublicKey) === signingKey.x25519_public_key &&
              bytesToBase64(expectedKemFingerprint) === bytesToBase64(recipient.kemKeyFingerprint),
            );
          if (!boundRecipient) {
            throw new TypeError(
              identityVersion === 1
                ? "Legacy MJKMSG V1 private info must use the registered ML-KEM-768 and X25519 key material"
                : "MJKMSG V1 private-info recipient does not match signing_key_set",
            );
          }
        } else {
          const normalizedEnvelope = envelopeToCBOR(
            envelope as unknown as MUIDPrivateInfoJSON,
          );
          if (bytesToBase64(normalizedEnvelope.fingerprint) !== signingKey.fingerprint) {
            throw new TypeError("private-info envelope fingerprint does not match signing_key");
          }
        }
      } catch (error) {
        throw new MajikUniversalIDDeserializationError(
          "metadata.private.envelope is malformed or exceeds supported limits.",
          error,
        );
      }
    }

    const signature = asRecord(d.signature, "signature");
    if (
      signature.algorithm !== SignatureAlgorithm.HYBRID_ED25519_ML_DSA_87
    ) {
      throw new MajikUniversalIDDeserializationError(
        "signature.algorithm must be the supported hybrid identity algorithm.",
      );
    }
    bytes(signature.signer_fingerprint, "signature.signer_fingerprint", MUID_FINGERPRINT_BYTES);
    bytes(signature.signer_ed_public_key, "signature.signer_ed_public_key", MUID_ED25519_PUBLIC_KEY_BYTES);
    bytes(signature.signer_ml_dsa_public_key, "signature.signer_ml_dsa_public_key", MUID_ML_DSA_87_PUBLIC_KEY_BYTES);
    bytes(signature.content_hash, "signature.content_hash", MUID_SHA256_BYTES);
    bytes(signature.ed_signature, "signature.ed_signature", MUID_ED25519_SIGNATURE_BYTES);
    bytes(signature.ml_dsa_signature, "signature.ml_dsa_signature", MUID_ML_DSA_87_SIGNATURE_BYTES);
    timestamp(signature.signed_at, "signature.signed_at");
    if (
      signature.signer_fingerprint !== signingKey.fingerprint ||
      signature.signer_ed_public_key !== signingKey.ed_public_key ||
      signature.signer_ml_dsa_public_key !== signingKey.ml_dsa_public_key
    ) {
      throw new MajikUniversalIDDeserializationError(
        "Identity signature signer keys must match the bound signing_key bundle.",
      );
    }

    if (
      !Array.isArray(signature.signed_fields) ||
      signature.signed_fields.length === 0 ||
      signature.signed_fields.length > 16
    ) {
      throw new MajikUniversalIDDeserializationError(
        "signature.signed_fields must contain between 1 and 16 entries.",
      );
    }
    const signedFields = signature.signed_fields.map((field, index) =>
      text(field, "signature.signed_fields[" + index + "]", 64),
    );
    if (new Set(signedFields).size !== signedFields.length) {
      throw new MajikUniversalIDDeserializationError(
        "signature.signed_fields must not contain duplicates.",
      );
    }

    const serializedEnvelope = signature.serialized_envelope;
    const maxSignatureBase64Chars = Math.ceil(
      (MAX_MUID_IDENTITY_SIGNATURE_BYTES * 4) / 3,
    ) + 4;
    if (
      typeof serializedEnvelope !== "string" ||
      serializedEnvelope.length === 0 ||
      serializedEnvelope.length > maxSignatureBase64Chars
    ) {
      throw new MajikUniversalIDDeserializationError(
        "signature.serialized_envelope exceeds the maximum supported size.",
      );
    }
    let embedded: unknown;
    try {
      embedded = decodeCanonicalBase64JSON(
        serializedEnvelope,
        "signature.serialized_envelope",
        MAX_MUID_IDENTITY_SIGNATURE_BYTES,
      );
    } catch (error) {
      throw new MajikUniversalIDDeserializationError(
        "Failed to parse signature.serialized_envelope: value is malformed.",
        error,
      );
    }
    const embeddedSignature = asRecord(
      embedded,
      "signature.serialized_envelope",
    );
    if (
      embeddedSignature.version !== 1 ||
      embeddedSignature.signerId !== signature.signer_fingerprint ||
      embeddedSignature.signerEdPublicKey !== signature.signer_ed_public_key ||
      embeddedSignature.signerMlDsaPublicKey !== signature.signer_ml_dsa_public_key ||
      embeddedSignature.contentHash !== signature.content_hash ||
      embeddedSignature.edSignature !== signature.ed_signature ||
      embeddedSignature.mlDsaSignature !== signature.ml_dsa_signature ||
      embeddedSignature.timestamp !== signature.signed_at
    ) {
      throw new MajikUniversalIDDeserializationError(
        "signature.serialized_envelope does not match the legacy signature projection.",
      );
    }

    const identityVersion = d.identity_version ?? 1;
    if (identityVersion !== 1 && identityVersion !== 2) {
      throw new MajikUniversalIDDeserializationError(
        "identity_version must be 1 or 2.",
      );
    }

    if (identityVersion === 2) {
      const keySet = d.signing_key_set as MUIDSigningKeyJSON;
      let normalized: ReturnType<typeof signingKeyToCBOR>;
      try {
        normalized = signingKeyToCBOR(keySet);
      } catch (error) {
        throw new MajikUniversalIDDeserializationError(
          "MUID v2 signing_key_set is invalid.",
          error,
        );
      }

      const core = new Map(
        normalized.keys.map((entry) => [
          entry.id,
          bytesToBase64(entry.publicKey),
        ]),
      );
      if (
        keySet.fingerprint !== signingKey.fingerprint ||
        core.get("classic:x25519") !== signingKey.x25519_public_key ||
        core.get("classic:ed25519") !== signingKey.ed_public_key ||
        core.get("pq:ml-kem-768") !== signingKey.ml_kem_public_key ||
        core.get("pq:ml-dsa-87") !== signingKey.ml_dsa_public_key
      ) {
        throw new MajikUniversalIDDeserializationError(
          "MUID v2 key set does not match its legacy compatibility key projection.",
        );
      }
    }
  }
}

// Freeze static methods
Object.freeze(MajikUniversalID);

// Freeze instance methods
Object.freeze(MajikUniversalID.prototype);
