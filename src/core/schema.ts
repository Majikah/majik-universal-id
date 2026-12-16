import type { MUIDSigningKeyJSON } from "../protocol/v1/muid/types.js";
/**
 * src/core/schema.ts
 *
 * MajikID — Universal Identity Schema
 * Full type definitions, interfaces, and enums.
 * No class implementations — pure schema layer.
 *
 * v1.2.0 — MajikUser integration
 * v1.3.0 — Moved into src/core/schema.ts; added MajikUniversalIDData
 */

import {
  ED25519PublicKey,
  MajikKeyAddress,
  MajikKeyFingerprint,
  MLDSA87PublicKey,
  MLKEM768PublicKey,
} from "@majikah/majik-key";
import {
  DeviceType,
  DiditStageStatus,
  SignatureVerificationOutcome,
  VerificationProvider,
  DiditStage,
  BiometricStatus,
  IPRiskLevel,
  IDTier,
  IDStatus,
  LanguageCode,
  ThemePreference,
  SocialPlatform,
  Gender,
  SignatureAlgorithm,
  NotificationChannel,
  VisibilityScope,
} from "./enums.js";
import { ED25519Signature, MLDSA87Signature } from "@majikah/majik-signature";

// ─────────────────────────────────────────────
// PRIMITIVE / SHARED TYPES
// ─────────────────────────────────────────────

/**
 * ISO 3166 country-code string used by identity profile and address fields.
 */
export type CountryCode = string;
/**
 * BCP 47 language tag describing a preferred language or locale.
 */
export type LanguageTag = string;
/**
 * ISO 4217 currency-code string.
 */
export type CurrencyCode = string;
/**
 * ISO 8601 date-time string with an explicit timezone or UTC designator.
 */
export type ISODateTime = string;
/**
 * Calendar date string in `YYYY-MM-DD` form.
 */
export type YYYYMMDD = `${number}-${number}-${number}`;
/**
 * Lowercase hexadecimal SHA3-512 digest (128 hexadecimal characters).
 */
export type SHA3_512Hash = string;
/**
 * Base64-encoded SHA-256 digest.
 */
export type SHA256Base64 = string;
/**
 * URL-safe Base64-encoded data.
 */
export type Base64URL = string;
/**
 * Standard Base64-encoded binary data.
 */
export type Base64 = string;
/**
 * Semantic Versioning string.
 */
export type SemVer = string;
/**
 * Telephone number represented in international E.164 form when normalized.
 */
export type E164Phone = string;
/**
 * Absolute URL represented as a string.
 */
export type URLString = string;

// ─────────────────────────────────────────────
// GEOLOCATION
// ─────────────────────────────────────────────

/**
 * Latitude and longitude coordinate pair.
 */
export interface GeoCoordinates {
  latitude: number;
  longitude: number;
  accuracy_meters?: number;
}

/**
 * Geographic and network location metadata associated with a verification session.
 */
export interface GeoLocation {
  ip_address: string;
  ip_version: 4 | 6;
  country_code: CountryCode;
  country_name: string;
  region?: string;
  city?: string;
  postal_code?: string;
  timezone?: string;
  coordinates?: GeoCoordinates;
  isp?: string;
  is_vpn?: boolean;
  is_proxy?: boolean;
  is_tor?: boolean;
}

// ─────────────────────────────────────────────
// DEVICE FINGERPRINT
// ─────────────────────────────────────────────

/**
 * Device and client characteristics observed during a verification session.
 */
export interface DeviceFingerprint {
  device_id: string;
  device_type: DeviceType;
  device_name?: string;
  os_name: string;
  os_version: string;
  browser_name?: string;
  browser_version?: string;
  user_agent: string;
  screen_resolution?: string;
  language: LanguageTag;
  timezone: string;
  hardware_concurrency?: number;
  canvas_fingerprint?: string;
  webgl_fingerprint?: string;
  installed_fonts_hash?: string;
  is_emulator?: boolean;
  is_rooted?: boolean;
}

// ─────────────────────────────────────────────
// MAJIK USER REFERENCE
// ─────────────────────────────────────────────

/**
 * Synchronized, non-authoritative snapshot of the MajikUser account associated with an identity.
 */
export interface MajikUserRef {
  user_id: string;
  email: string;
  display_name: string;
  /** SHA-256 of MajikUser.id, base64 */
  user_hash: Base64;
  is_restricted: boolean;
  restricted_until?: ISODateTime;
  email_verified: boolean;
  phone_verified: boolean;
  identity_verified: boolean;
  last_synced_at: ISODateTime;
}

// ─────────────────────────────────────────────
// MAJIK KEY — PUBLIC BUNDLE
// ─────────────────────────────────────────────

/**
 * Public portion of the MajikKey bundle associated with an identity generation.
 */
export interface MajikKeyPublicBundle {
  fingerprint: string;
  x25519_public_key: MajikKeyAddress; // 32 bytes
  ed_public_key: ED25519PublicKey; // 32 bytes
  ml_dsa_public_key: MLDSA87PublicKey; // 2592 bytes
  ml_kem_public_key: MLKEM768PublicKey; // 1184 bytes
  kdf_version: 1 | 2;
  registered_at: ISODateTime;
}

// ─────────────────────────────────────────────
// MAJIK SIGNATURE RECORD
// ─────────────────────────────────────────────

/**
 * Serialized Majik Signature envelope metadata used by identity signature records.
 */
export interface MajikSignatureEnvelope {
  version: 1;
  signer_id: string;
  signer_ed_public_key: ED25519PublicKey;
  signer_ml_dsa_public_key: MLDSA87PublicKey;
  content_hash: SHA256Base64;
  ed_signature: ED25519Signature;
  ml_dsa_signature: MLDSA87Signature;
  content_type?: string;
  signed_at: ISODateTime;
}

/**
 * Record of a content-signature verification result and its signer context.
 */
export interface SignatureVerificationEntry {
  verification_id: string;
  signature_record_id: string;
  verified_with_fingerprint: string;
  outcome: SignatureVerificationOutcome;
  both_algorithms_passed: boolean;
  ed25519_passed: boolean;
  ml_dsa_passed: boolean;
  content_hash_matched: boolean;
  verified_at: ISODateTime;
  verifier_ip?: string;
  context?: string;
}

/**
 * Audit record describing a signature created or verified through this identity.
 */
export interface MajikSignatureRecord {
  record_id: string;
  envelope: MajikSignatureEnvelope;
  serialized: Base64;
  content_label?: string;
  content_type?: string;
  content_size_bytes?: number;
  content_sha3_hash?: SHA3_512Hash;
  registered_at: ISODateTime;
  is_revoked: boolean;
  revoked_at?: ISODateTime;
  revocation_reason?: string;
  verification_log?: SignatureVerificationEntry[];
}

// ─────────────────────────────────────────────
// DIDIT — 5-STAGE VERIFICATION WORKFLOW
// ─────────────────────────────────────────────

/**
 * Session telemetry and provider metadata captured for an identity verification session.
 */
export interface DiditSessionLog {
  session_id: string;
  initiated_at: ISODateTime;
  completed_at?: ISODateTime;
  ip_address: string;
  location: GeoLocation;
  device: DeviceFingerprint;
  provider: VerificationProvider;
  sdk_version?: SemVer;
}

/**
 * Normalized identity-document verification result.
 */
export interface DiditIDVerification {
  stage: "id_verification";
  status: DiditStageStatus;
  document_type: DocumentType | string;
  document_number: string; // encrypted at rest
  issuing_country: CountryCode;
  issuing_authority?: string;
  issue_date?: ISODateTime;
  expiry_date?: ISODateTime;
  mrz_line1?: string; // encrypted
  mrz_line2?: string; // encrypted
  document_image_front_hash: SHA3_512Hash;
  document_image_back_hash?: SHA3_512Hash;
  nfc_chip_read?: boolean;
  document_verified: boolean;
  verification_score?: number;
  failure_reason?: string;
  completed_at?: ISODateTime;
}

/**
 * Normalized liveness-check result.
 */
export interface DiditLiveness {
  stage: "liveness";
  status: DiditStageStatus;
  liveness_check_passed: boolean;
  liveness_score?: number;
  spoof_detection_passed?: boolean;
  spoof_type_detected?: string;
  biometric_status: BiometricStatus;
  selfie_image_hash: SHA3_512Hash;
  audit_image_urls?: URLString[];
  failure_reason?: string;
  completed_at?: ISODateTime;
}

/**
 * Normalized face-match result.
 */
export interface DiditFaceMatch {
  stage: "face_match";
  status: DiditStageStatus;
  face_match_passed: boolean;
  face_match_score?: number;
  match_threshold?: number;
  failure_reason?: string;
  completed_at?: ISODateTime;
}

/**
 * Normalized phone-verification result.
 */
export interface DiditPhoneVerification {
  stage: "phone_verification";
  status: DiditStageStatus;
  phone_number: E164Phone;
  carrier?: string;
  line_type?: "mobile" | "landline" | "voip" | "unknown";
  country_code: CountryCode;
  otp_verified: boolean;
  otp_method?: "sms" | "call" | "whatsapp" | "string";
  phone_matches_document_country?: boolean;
  failure_reason?: string;
  completed_at?: ISODateTime;
}

/**
 * Normalized IP and location-risk analysis result.
 */
export interface DiditIPAnalysis {
  stage: "ip_analysis";
  status: DiditStageStatus;
  ip_address: string;
  ip_version: 4 | 6;
  risk_level: IPRiskLevel;
  risk_score?: number;
  country_code: CountryCode;
  is_vpn: boolean;
  is_proxy: boolean;
  is_tor: boolean;
  is_hosting_provider: boolean;
  is_known_attacker?: boolean;
  isp?: string;
  asn?: string;
  ip_matches_phone_country?: boolean;
  ip_matches_document_country?: boolean;
  geo_location: GeoLocation;
  failure_reason?: string;
  completed_at?: ISODateTime;
}

/**
 * Normalized anti-money-laundering screening result.
 */
export interface DiditAMLScreening {
  screened_at: ISODateTime;
  is_pep: boolean;
  is_sanctioned: boolean;
  watchlist_hits: string[];
  risk_score?: number;
  screening_provider?: string;
}

/**
 * Aggregate verification state, stage results, session metadata, and derived identity tier.
 */
export interface DiditVerification {
  verification_id: string;
  didit_reference_id: string;
  tier: IDTier;
  status: IDStatus;
  session: DiditSessionLog;
  id_verification?: DiditIDVerification;
  liveness?: DiditLiveness;
  face_match?: DiditFaceMatch;
  phone_verification?: DiditPhoneVerification;
  ip_analysis?: DiditIPAnalysis;
  aml_screening?: DiditAMLScreening;
  all_stages_passed: boolean;
  completed_stages: DiditStage[];
  verified_at?: ISODateTime;
  expires_at?: ISODateTime;
  re_verification_required: boolean;
  rejection_reason?: string;
  raw_result_hash?: SHA3_512Hash;
}

// ─────────────────────────────────────────────
// METADATA
// ─────────────────────────────────────────────

/**
 * Public-facing identity profile fields that may be exposed subject to application policy.
 */
export interface PublicProfile {
  display_name?: string;
  avatar_url?: URLString;
  bio?: string;
  website?: URLString;
  location_label?: string;
  preferred_language: LanguageCode;
  preferred_currency?: CurrencyCode;
  theme?: ThemePreference;
  social_handles?: Partial<Record<SocialPlatform, string>>;
  badges?: string[];
  verified_at_display?: ISODateTime;
}

/**
 * Structured postal address intended to be stored inside encrypted private personal information.
 */
export interface PostalAddress {
  line1: string;
  line2?: string;
  barangay?: string;
  city: string;
  state_province?: string;
  postal_code: string;
  country: CountryCode;
  is_verified?: boolean;
  verified_at?: ISODateTime;
}

/**
 * The plaintext private personal information fields.
 * These are NEVER stored or serialized in plaintext — they are always
 * encrypted into an EncryptedPrivateInfo envelope before persistence.
 *
 * Only accessible in memory after successful decryption via:
 *   - MajikUniversalID.fromJSON(json, key)
 *   - majikId.decryptPrivate(key)
 */
export interface PrivatePersonalInfo {
  legal_first_name: string;
  legal_middle_name?: string;
  legal_last_name: string;
  legal_name_suffix?: string;
  date_of_birth: YYYYMMDD;
  place_of_birth?: string;
  nationality: CountryCode;
  dual_nationality?: CountryCode;
  gender: Gender;
  civil_status?: string;
  primary_email: string;
  secondary_email?: string;
  primary_phone: E164Phone;
  secondary_phone?: E164Phone;
  home_address?: PostalAddress;
  mailing_address?: PostalAddress;
  // Government IDs
  tax_id?: string;
  national_id_number?: string;
  social_security_number?: string;
  philhealth_id?: string;
  pagibig_id?: string;
  sss_id?: string;
  bank_verification_number?: string;
  credit_score_tier?: string;
}

/**
 * The encrypted form of PrivatePersonalInfo.
 *
 * `envelope` is a versioned encrypted-envelope representation — the plaintext was
 * JSON.stringify(PrivatePersonalInfo) before encryption.
 *
 * `rehydrated` is the in-memory decrypted value after a successful
 * decryptPrivate() call. It is:
 *   - NEVER included in toJSON() output
 *   - NEVER serialized to disk or transmitted
 *   - Present only for the lifetime of the current class instance
 *
 * The `encrypted` discriminant allows TypeScript to narrow the union.
 */
/**
 * Versioned private-info envelope written by current MUID V2 identities.
 * The bytes are the exact canonical native MJKMSG V1 representation encoded
 * as padded Base64 for JSON persistence. CBOR persistence stores raw bytes.
 */
export interface MJKMSGV1PrivateInfoJSON {
  readonly format: "mjkmsg-v1";
  readonly bytes: string;
}

/**
 * Private-info envelope formats accepted by the version-aware identity facade.
 * Historical MUID V1 and early MUID V2 artifacts continue to use MJKMSG V3.
 */
export type MUIDPrivateInfoEnvelopeJSON =
  | import("@majikah/majik-envelope").MajikEnvelopeV3JSON
  | MJKMSGV1PrivateInfoJSON;

/**
 * Current MUID V2 private-information storage wrapper. The bytes field contains
 * the exact canonical native MJKMSG V1 representation encoded as Base64 in JSON.
 */
export interface MJKMSGV1PrivateInfoJSON {
  readonly format: "mjkmsg-v1";
  readonly bytes: string;
}

/** Version-aware formats accepted by the identity facade. */
export type MUIDPrivateInfoEnvelopeJSON =
  | import("@majikah/majik-envelope").MajikEnvelopeV3JSON
  | MJKMSGV1PrivateInfoJSON;

export interface EncryptedPrivateInfo {
  readonly encrypted: true;
  /**
   * Serialized, versioned encrypted private-info envelope. MJKMSG V1 uses
   * the selected ML-KEM key and the bound X25519 key agreement material.
   *
   * Absent only when metadata.didit.tier === IDTier.PENDING_REVERIFICATION —
   * i.e. immediately after rotateKey(), before the next Didit session
   * completes and rebuilds private info under the new key. Every other
   * tier value requires this to be present; see _validateJSON().
   */
  envelope?: MUIDPrivateInfoEnvelopeJSON;
  /**
   * In-memory only — populated after decryptPrivate().
   * Stripped from toJSON() output — never persisted.
   */
  rehydrated?: PrivatePersonalInfo;
}

/**
 * The private info field on MajikIDMetadata.
 * Always serialized as EncryptedPrivateInfo.
 * The PrivatePersonalInfo union arm only ever exists in-memory
 * during create() before the first encryption.
 */
export type PrivateInfoField = EncryptedPrivateInfo;

/**
 * Auditable consent grant or revocation entry, including recipient, scopes, timestamps, and active state.
 */
export interface ConsentEntry {
  consent_id: string;
  granted_to: string;
  scopes: string[];
  granted_at: ISODateTime;
  expires_at?: ISODateTime;
  revoked_at?: ISODateTime;
  is_active: boolean;
}

/**
 * Identity metadata grouped into public profile, encrypted private info, verification, consent, and extension claims.
 */
export interface MajikIDMetadata {
  schema_version: SemVer;
  public: PublicProfile;
  /**
   * Private personal info — always encrypted at rest.
   * Access the decrypted data via MajikUniversalID.privateInfo getter
   * (requires prior decryptPrivate() call or key provided to fromJSON()).
   */
  private: PrivateInfoField;
  didit: DiditVerification;
  custom_claims?: Record<string, unknown>;
  consent_log?: ConsentEntry[];
}

// ─────────────────────────────────────────────
// MAJIKID SIGNATURE
// ─────────────────────────────────────────────

/**
 * Hybrid identity-attestation projection bound to the identity hash and signer key bundle.
 */
export interface MajikIDSignature {
  algorithm: SignatureAlgorithm;
  signer_fingerprint: MajikKeyFingerprint;
  signer_ed_public_key: ED25519PublicKey;
  signer_ml_dsa_public_key: MLDSA87PublicKey;
  content_hash: SHA256Base64;
  ed_signature: ED25519Signature;
  ml_dsa_signature: MLDSA87Signature;
  signed_fields: string[];
  signed_at: ISODateTime;
  serialized_envelope: Base64;
}

// ─────────────────────────────────────────────
// SETTINGS
// ─────────────────────────────────────────────

/**
 * Identity notification preferences.
 */
export interface NotificationSettings {
  channels: NotificationChannel[];
  security_alerts: boolean;
  login_notifications: boolean;
  verification_updates: boolean;
  marketing: boolean;
}

/**
 * Identity privacy, sharing, analytics, and data-portability preferences.
 */
export interface PrivacySettings {
  profile_visibility: VisibilityScope;
  share_with_partners: boolean;
  allow_analytics: boolean;
  data_retention_years?: number;
  gdpr_consent?: boolean;
  data_portability_enabled: boolean;
}

/**
 * Identity security preferences and trusted-device settings.
 */
export interface SecuritySettings {
  two_factor_enabled: boolean;
  two_factor_method?: "totp" | "sms" | "email" | "hardware_key";
  login_session_timeout_minutes: number;
  trusted_devices: string[];
  ip_allowlist?: string[];
  require_reverification_days?: number;
}

/**
 * Combined notification, privacy, security, locale, and timezone preferences.
 */
export interface MajikIDSettings {
  notification: NotificationSettings;
  privacy: PrivacySettings;
  security: SecuritySettings;
  locale: LanguageTag;
  timezone: string;
}

// ─────────────────────────────────────────────
// ROOT MAJIKID INTERFACE
// ─────────────────────────────────────────────

/**
 * Full persisted Majik Universal ID record.
 *
 * @remarks
 * Identity v2 records include a versioned namespaced signing-key set and v2 integrity commitment. Legacy v1 records remain supported.
 */
export interface MajikID {
  /** Identity hashing/signing protocol generation. Missing means legacy v1. */
  identity_version?: 1 | 2;
  /** Extensible public key set used by MUID v2 hashing and attestations. */
  signing_key_set?: MUIDSigningKeyJSON;
  id: string;
  user_id: string;
  username: string | null;
  account_id: string;
  /**
   * Primary X25519 public key, base64 — 32 bytes.
   * Fingerprint (SHA-256 of this key) = signerId in MajikSignature envelopes.
   */
  public_key: Base64;
  /**
   * The single MajikKey bundle bound to this identity.
   * A MajikUniversalID is permanently bound to exactly one MajikKey.
   * To use a different key, create a new MajikUniversalID.
   */
  signing_key: MajikKeyPublicBundle;
  user_ref: MajikUserRef;
  metadata: MajikIDMetadata;
  signature: MajikIDSignature;
  signature_records?: MajikSignatureRecord[];
  settings: MajikIDSettings;
  timestamp: ISODateTime;
  last_update: ISODateTime;
  hash: SHA3_512Hash;
}

// ─────────────────────────────────────────────
// PROJECTION TYPES
// ─────────────────────────────────────────────

/**
 * Optional bridge describing verification state synchronized to the associated user account.
 */
export interface UserVerificationBridge {
  email_verified: boolean;
  phone_verified: boolean;
  identity_verified: boolean;
}

/**
 * Public-safe identity projection that omits private personal information and internal cryptographic material.
 */
export type MajikIDPublicView = Pick<
  MajikID,
  "id" | "public_key" | "hash" | "timestamp"
> & {
  public_profile: PublicProfile;
  tier: IDTier;
  status: IDStatus;
  display_name: string;
  /** Public key material needed to verify any content signed by this identity */
  signing_key: Pick<
    MajikKeyPublicBundle,
    | "fingerprint"
    | "ed_public_key"
    | "ml_dsa_public_key"
    | "ml_kem_public_key"
    | "registered_at"
  >;
  /**
   * Per-stage verification pass/fail map derived from completed_stages.
   * All five DiditStage keys are always present — false means not yet passed.
   * This is safe for public consumption: it reveals verification state only,
   * never the underlying personal data that drove each stage outcome.
   */
  verification_stages: Record<DiditStage, boolean>;
  user_id: string;
  username: string | null;
};

/**
 * Compact summary of identity verification progress and current tier.
 */
export interface MajikIDVerificationSummary {
  id: string;
  tier: IDTier;
  status: IDStatus;
  is_verified: boolean;
  verified_at?: ISODateTime;
  didit_reference_id: string;
  all_stages_passed: boolean;
  completed_stages: DiditStage[];
  biometric_status: BiometricStatus;
  aml_clear: boolean;
  ip_risk_level?: IPRiskLevel;
  user_verification: UserVerificationBridge;
  username: string | null;
}

/**
 * Public signing keys resolved for a signer fingerprint.
 */
export interface ResolvedSignerPublicKeys {
  signerId: string;
  edPublicKey: Uint8Array;
  mlDsaPublicKey: Uint8Array;
}

// ─────────────────────────────────────────────
// INTERNAL CONSTRUCTOR DATA
// (used only by MajikUniversalID constructor)
// ─────────────────────────────────────────────

/**
 * Complete domain data used to initialize or reconstruct a MajikUniversalID instance.
 */
export interface MajikUniversalIDData {
  /** Identity hashing/signing protocol generation. Missing means legacy v1. */
  identity_version?: 1 | 2;
  /** Extensible public key set used by MUID v2 hashing and attestations. */
  signing_key_set?: MUIDSigningKeyJSON;
  id: string;
  user_id: string;
  username: string | null;
  account_id: string;
  public_key: Base64;
  signing_key: MajikKeyPublicBundle;
  user_ref: MajikUserRef;
  metadata: MajikIDMetadata;
  signature: MajikIDSignature;
  settings: MajikIDSettings;
  timestamp: ISODateTime;
  last_update: ISODateTime;
  hash: SHA3_512Hash;
}

/**
 * Reason for a key-generation transition: routine voluntary rotation or compromise response.
 */
export type RotationReason = "voluntary" | "compromised";
/**
 * Authorization path used for a key-generation transition.
 */
export type RotationAuthorizedVia = "old_key_signature" | "step_up_auth";
/**
 * Lifecycle status of a key generation in the identity's generation ledger.
 */
export type KeyGenerationStatus = "active" | "rotated" | "revoked_compromised";

/**
 * Auditable record for one key generation, including activation, deactivation, authorization, and bundle commitment.
 */
export interface KeyGenerationRecord {
  id: string;
  muid_id: string;
  fingerprint: MajikKeyFingerprint;
  bundle_hash: SHA3_512Hash;
  kdf_version: 1 | 2;
  status: KeyGenerationStatus;
  activated_at: ISODateTime;
  deactivated_at?: ISODateTime;
  reason?: RotationReason;
  authorized_via?: RotationAuthorizedVia;
  rotation_certificate?: unknown; // MajikSignatureJSON — typed loosely here to avoid a schema.ts → majik-signature dependency
}

/**
 * Trust classification assigned to a signature after matching its signer to current or historical identity key material.
 */
export type SignatureTrustLevel =
  | "active_at_signing" // verified against current signing_key — fast path
  | "historically_valid" // verified against a past generation, inside its valid window
  | "signed_after_rotation" // signed_at falls after deactivated_at — tamper/reuse signal
  | "signed_before_activation" // signed_at falls before activated_at — clock skew or backdating
  | "key_mismatch" // embedded keys don't match the ledger's bundle_hash for this fingerprint
  | "unknown_signer"; // fingerprint never bound to this identity
