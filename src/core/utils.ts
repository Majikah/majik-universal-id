/**
 * src/core/utils.ts
 *
 * Pure utility functions for MajikUniversalID.
 * No side effects. No class dependencies. No I/O.
 *
 * ── CHANGELOG ───────────────────────────────────────────────────────────────
 *
 * mapNodeStatus()
 *   - Added "Expired" → DiditStageStatus.FAILED.
 *     The Kyc Expired webhook sets individual node statuses to "Expired"
 *     (e.g. id_verification.status = "Expired"). Without this entry the
 *     function fell through to the ?? default (NOT_STARTED), which is wrong —
 *     an expired document node should be treated as a failure, not unstarted.
 *
 * mapSessionStatus()
 *   - "Kyc Expired" and "Resubmitted" were already present. Confirmed correct.
 *
 * verifyWebhookSignature()
 *   - Renamed _shortenFloats → _roundFloats and fixed the condition.
 *     The old condition `obj % 1 === 0` is always true for integers AND for
 *     whole-number floats, so it never rounded anything. Didit's V2 canonical
 *     form rounds non-integer floats to 4 decimal places. Fixed accordingly.
 *   - Renamed internal _hmacSHA256 → _hmacSHA256Match (returns boolean directly).
 *
 * verifyWebhookSignatureRaw() — NEW
 *   - Accepts rawBody string directly (preferred in CF Workers where the raw
 *     bytes are available before parsing). Verifies HMAC against the raw string
 *     first, then falls back to object canonical form, then simple signature.
 *
 * normalizeToE164()
 *   - Strips "tel:" prefix (observed in carrier data).
 *   - No longer fabricates a "+" prefix for ambiguous numbers — returns the
 *     cleaned string as-is if it doesn't already start with "+".
 *
 * ── END CHANGELOG ────────────────────────────────────────────────────────────
 */

import { sha3_512 } from "@noble/hashes/sha3.js";
import { KeyId } from "@majikah/majik-key";

import {
  IDTier,
  IDStatus,
  DiditStage,
  DiditStageStatus,
  DocumentType,
  Gender,
} from "./enums.js";
import type { MUIDPrivateInfoJSON, MUIDSigningKeyJSON } from "../protocol/v1/muid/types.js";
import type { MUIDPrivateInfoEnvelopeJSON } from "./schema.js";
import type { MUIDPrivateInfoEnvelopeJSON } from "./schema.js";

import type {
  MajikID,
  MajikKeyPublicBundle,
  DiditVerification,
  ISODateTime,
  SHA3_512Hash,
  Base64,
  CountryCode,
  YYYYMMDD,
} from "./schema.js";

import type {
  DiditNodeStatus,
  DiditSessionStatus,
  DiditWebhookHeaders,
} from "./didit/schema.js";

import {
  MajikUniversalIDKeyError,
  MajikUniversalIDValidationError,
  MajikUniversalIDWebhookSignatureError,
} from "./errors.js";

// ─────────────────────────────────────────────
// CONSTANTS
// ─────────────────────────────────────────────

/**
 * Current schema version written into newly created identity records.
 */
export const SCHEMA_VERSION = "1.3.0" as const;
/**
 * Semantic version of the Majik Universal ID SDK.
 */
export const MAJIK_UNIVERSAL_ID_VERSION = "2.0.0" as const;

/** Days a verified identity is locked from mutation after verification */
export const VERIFICATION_LOCK_DAYS = 30;

// ─────────────────────────────────────────────
// UUID v7
// ─────────────────────────────────────────────

/**
 * Generate a time-ordered UUID version 7 identifier.
 */
export function uuidv7(): string {
  const nowMs = Date.now();
  const timeHigh = Math.floor(nowMs / 0x100000000);
  const timeLow = nowMs & 0xffffffff;

  const bytes = new Uint8Array(16);
  const view = new DataView(bytes.buffer);

  view.setUint32(0, timeHigh & 0xffff);
  view.setUint32(2, timeLow);

  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  const rand = new Uint8Array(10);
  crypto.getRandomValues(rand);
  bytes.set(rand, 6);
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join("-");
}

// ─────────────────────────────────────────────
// HASHING
// ─────────────────────────────────────────────

/**
 * Compute a SHA3-512 digest of a UTF-8 string and return lowercase hexadecimal.
 */
export function computeSHA3_512(input: string): SHA3_512Hash {
  const bytes = sha3_512(new TextEncoder().encode(input));
  return Array.from<number>(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Compute a SHA3-512 digest of raw bytes and return lowercase hexadecimal.
 */
export function computeSHA3_512Bytes(input: Uint8Array): SHA3_512Hash {
  const bytes = sha3_512(input);
  return Array.from<number>(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * The four core public-key values committed by the legacy v1 identity hash.
 */
export interface IDHashKeyMaterial {
  x25519_public_key: Base64;
  ed_public_key: Base64;
  ml_kem_public_key: Base64;
  ml_dsa_public_key: Base64;
}

/**
 * Compute the MajikID integrity hash.
 * Canonical: `${id}:${user_id}:${timestamp}:${x25519}:${ed25519}:${mlkem}:${mldsa}`
 */
export function computeIDHash(
  id: string,
  user_id: string,
  timestamp: ISODateTime,
  keys: IDHashKeyMaterial,
): SHA3_512Hash {
  const canonical = [
    id,
    user_id,
    timestamp,
    keys.x25519_public_key,
    keys.ed_public_key,
    keys.ml_kem_public_key,
    keys.ml_dsa_public_key,
  ].join(":");
  return computeSHA3_512(canonical);
}

/**
 * Append an unsigned 32-bit big-endian length followed by the bytes.
 * Used by the v2 canonical identity construction to avoid delimiter ambiguity.
 */
function appendLengthPrefixed(
  target: Uint8Array[],
  value: Uint8Array,
): void {
  if (value.byteLength > 0xffffffff) {
    throw new TypeError("MUID canonical field exceeds the uint32 length limit");
  }
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, value.byteLength, false);
  target.push(length, value);
}

function appendUint32(target: Uint8Array[], value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) {
    throw new TypeError("MUID canonical integer must be an unsigned uint32");
  }
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  target.push(bytes);
}

function concatCanonicalBytes(chunks: readonly Uint8Array[]): Uint8Array {
  const length = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function compareByteArrays(a: Uint8Array, b: Uint8Array): number {
  const length = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.byteLength - b.byteLength;
}

/**
 * Canonical, domain-separated digest of the encrypted MajikEnvelope payload.
 *
 * This deliberately does not hash JSON.stringify() or CBOR map bytes. Each
 * field is encoded explicitly and length-prefixed, so map insertion order and
 * runtime-specific object serialization cannot alter the commitment.
 */
export function computeMUIDPrivateInfoHash(
  envelope?: MUIDPrivateInfoEnvelopeJSON,
): SHA3_512Hash {
  const chunks: Uint8Array[] = [
    new TextEncoder().encode("majik-universal-id-private-info-v1:"),
  ];

  if (!envelope) {
    chunks.push(new Uint8Array([0]));
    return computeSHA3_512Bytes(concatCanonicalBytes(chunks));
  }

  if ("format" in envelope) {
    if (envelope.format !== "mjkmsg-v1") {
      throw new TypeError("Unsupported MUID private-info envelope format");
    }
    const encoded = envelope.bytes;
    if (
      typeof encoded !== "string" ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)
    ) {
      throw new TypeError("MJKMSG V1 private-info bytes must be canonical padded Base64");
    }
    const bytes = base64ToBytes(encoded);
    if (bytes.byteLength < 1 || bytes.byteLength > 64 * 1024 * 1024) {
      throw new TypeError("MJKMSG V1 private-info bytes are empty or exceed the supported size");
    }
    chunks.push(new Uint8Array([2]));
    appendLengthPrefixed(chunks, bytes);
    return computeSHA3_512Bytes(concatCanonicalBytes(chunks));
  }

  if (envelope.version !== 3) {
    throw new TypeError("Unsupported legacy MUID private-info envelope version");
  }

  const envelopeRecord = envelope as unknown as Record<string, unknown>;
  for (const field of Object.keys(envelopeRecord)) {
    if (!["version", "fingerprint", "payload", "plaintext"].includes(field)) {
      throw new TypeError("MUID private-info envelope contains unsupported field: " + field);
    }
  }
  // MajikEnvelope.toJSON() currently emits an own plaintext property whose
  // value is undefined for an encrypted envelope. That empty compatibility
  // field is tolerated; any actual plaintext value is forbidden.
  if (envelopeRecord.plaintext !== undefined) {
    throw new TypeError("MUID private-info envelope must not contain plaintext");
  }

  const payloadRecord = envelope.payload as unknown as Record<string, unknown>;
  const hasSinglePayload = Object.prototype.hasOwnProperty.call(
    payloadRecord,
    "mlKemCipherText",
  );
  const hasGroupPayload = Object.prototype.hasOwnProperty.call(
    payloadRecord,
    "keys",
  );
  if (hasSinglePayload === hasGroupPayload) {
    throw new TypeError("MUID private-info envelope payload discriminator is invalid");
  }
  const allowedPayloadFields = hasSinglePayload
    ? ["iv", "ciphertext", "mlKemCipherText"]
    : ["iv", "ciphertext", "keys"];
  for (const field of Object.keys(payloadRecord)) {
    if (!allowedPayloadFields.includes(field)) {
      throw new TypeError("MUID private-info payload contains unsupported field: " + field);
    }
  }

  chunks.push(new Uint8Array([1]));
  const fingerprint = base64ToBytes(envelope.fingerprint);
  if (fingerprint.byteLength !== 32) {
    throw new TypeError("MUID private-info fingerprint must be 32 bytes");
  }
  appendLengthPrefixed(chunks, fingerprint);
  chunks.push(new Uint8Array([ "mlKemCipherText" in envelope.payload ? 1 : 2 ]));

  const iv = base64ToBytes(envelope.payload.iv);
  if (iv.byteLength !== 12) {
    throw new TypeError("MUID private-info IV must be 12 bytes");
  }
  appendLengthPrefixed(chunks, iv);

  const ciphertext = base64ToBytes(envelope.payload.ciphertext);
  if (ciphertext.byteLength < 16) {
    throw new TypeError("MUID private-info ciphertext must include an AES-GCM tag");
  }
  appendLengthPrefixed(chunks, ciphertext);

  if ("mlKemCipherText" in envelope.payload) {
    const kemCiphertext = base64ToBytes(envelope.payload.mlKemCipherText);
    if (kemCiphertext.byteLength !== 1088) {
      throw new TypeError("MUID private-info ML-KEM-768 ciphertext must be 1,088 bytes");
    }
    appendLengthPrefixed(chunks, kemCiphertext);
  } else {
    const recipients = envelope.payload.keys.map((entry) => {
      const recipient = entry as unknown as Record<string, unknown>;
      for (const field of Object.keys(recipient)) {
        if (!["fingerprint", "mlKemCipherText", "encryptedAesKey"].includes(field)) {
          throw new TypeError("MUID group recipient contains unsupported field: " + field);
        }
      }
      return {
        fingerprint: base64ToBytes(entry.fingerprint),
        mlKemCipherText: base64ToBytes(entry.mlKemCipherText),
        encryptedAesKey: base64ToBytes(entry.encryptedAesKey),
      };
    }).sort((a, b) => compareByteArrays(a.fingerprint, b.fingerprint));

    if (recipients.length === 0 || recipients.length > 128) {
      throw new TypeError("MUID group envelope must contain between 1 and 128 recipients");
    }
    for (let i = 0; i < recipients.length; i++) {
      const recipient = recipients[i];
      if (recipient.fingerprint.byteLength !== 32) {
        throw new TypeError("MUID envelope recipient fingerprint must be 32 bytes");
      }
      if (i > 0 && compareByteArrays(recipients[i - 1].fingerprint, recipient.fingerprint) === 0) {
        throw new TypeError("MUID group envelope contains duplicate recipient fingerprints");
      }
      if (recipient.mlKemCipherText.byteLength !== 1088) {
        throw new TypeError("MUID group recipient ML-KEM-768 ciphertext must be 1,088 bytes");
      }
      if (recipient.encryptedAesKey.byteLength !== 32) {
        throw new TypeError("MUID group encrypted AES key must be 32 bytes");
      }
    }

    appendUint32(chunks, recipients.length);
    for (const recipient of recipients) {
      appendLengthPrefixed(chunks, recipient.fingerprint);
      appendLengthPrefixed(chunks, recipient.mlKemCipherText);
      appendLengthPrefixed(chunks, recipient.encryptedAesKey);
    }
  }

  return computeSHA3_512Bytes(concatCanonicalBytes(chunks));
}

/**
 * Compute the v2 MUID identity hash over identity coordinates, every
 * namespaced public key and the encrypted-private-info commitment.
 *
 * Key entries are sorted by their identifier and length-prefixed. Unknown
 * future identifiers are included as opaque public-key material; this hash
 * function does not claim that an unknown algorithm is usable or trusted.
 */
export function computeMUIDIdentityHashV2(
  id: string,
  user_id: string,
  timestamp: ISODateTime,
  signingKeySet: MUIDSigningKeyJSON,
  privateInfo?: MUIDPrivateInfoEnvelopeJSON,
): SHA3_512Hash {
  if (signingKeySet.version !== 1) {
    throw new TypeError("Unsupported MUID key-set schema version");
  }
  if (!id || !user_id || !timestamp) {
    throw new TypeError("MUID v2 identity coordinates must be non-empty");
  }
  if (
    privateInfo &&
    !("format" in privateInfo) &&
    privateInfo.fingerprint !== signingKeySet.fingerprint
  ) {
    throw new TypeError(
      "MUID private-info fingerprint must match the active key-set fingerprint",
    );
  }
  if (!Number.isSafeInteger(signingKeySet.keysVersion) || signingKeySet.keysVersion < 1) {
    throw new TypeError("MUID keysVersion must be a positive safe integer");
  }

  const fingerprint = base64ToBytes(signingKeySet.fingerprint);
  if (fingerprint.byteLength !== 32) {
    throw new TypeError("MUID key-set fingerprint must be 32 bytes");
  }
  if (!Array.isArray(signingKeySet.keys) || signingKeySet.keys.length === 0 || signingKeySet.keys.length > 64) {
    throw new TypeError("MUID key set must contain between 1 and 64 keys");
  }

  const entries = signingKeySet.keys.map((entry) => ({
    id: entry.id,
    idBytes: new TextEncoder().encode(entry.id),
    publicKey: base64ToBytes(entry.publicKey),
  })).sort((a, b) => {
    if (a.id < b.id) return -1;
    if (a.id > b.id) return 1;
    return 0;
  });

  const seen = new Set<string>();
  for (const entry of entries) {
    if (!/^[a-z0-9][a-z0-9._-]*:[a-z0-9][a-z0-9._-]*$/.test(entry.id)) {
      throw new TypeError("MUID key identifiers must use family:name namespacing");
    }
    if (seen.has(entry.id)) {
      throw new TypeError("MUID key set contains duplicate identifier: " + entry.id);
    }
    seen.add(entry.id);
    if (entry.publicKey.byteLength === 0 || entry.publicKey.byteLength > 16 * 1024) {
      throw new TypeError("MUID public key has an invalid byte length: " + entry.id);
    }
  }

  const chunks: Uint8Array[] = [
    new TextEncoder().encode("majik-universal-id-identity-v2:"),
  ];
  appendLengthPrefixed(chunks, new TextEncoder().encode(id));
  appendLengthPrefixed(chunks, new TextEncoder().encode(user_id));
  appendLengthPrefixed(chunks, new TextEncoder().encode(timestamp));
  appendLengthPrefixed(chunks, fingerprint);
  appendUint32(chunks, signingKeySet.keysVersion);
  appendUint32(chunks, entries.length);

  for (const entry of entries) {
    appendLengthPrefixed(chunks, entry.idBytes);
    appendLengthPrefixed(chunks, entry.publicKey);
  }

  appendLengthPrefixed(
    chunks,
    base64HexToBytes(computeMUIDPrivateInfoHash(privateInfo)),
  );

  return computeSHA3_512Bytes(concatCanonicalBytes(chunks));
}

function base64HexToBytes(hex: string): Uint8Array {
  if (hex.length !== 128 || !/^[0-9a-f]{128}$/.test(hex)) {
    throw new TypeError("MUID private-info hash must be a 64-byte SHA3-512 hex digest");
  }
  const bytes = new Uint8Array(64);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/** Version-aware hash verification. Legacy v1 hashing remains byte-for-byte unchanged. */
export function verifyIDHash(record: MajikID): boolean {
  if (record.identity_version === 2) {
    if (!record.signing_key_set) return false;
    try {
      return computeMUIDIdentityHashV2(
        record.id,
        record.user_id,
        record.timestamp,
        record.signing_key_set,
        record.metadata.private.envelope,
      ) === record.hash;
    } catch {
      return false;
    }
  }

  const k = record.signing_key;
  if (!k) return false;
  const expected = computeIDHash(record.id, record.user_id, record.timestamp, {
    x25519_public_key: k.x25519_public_key,
    ed_public_key: k.ed_public_key,
    ml_kem_public_key: k.ml_kem_public_key,
    ml_dsa_public_key: k.ml_dsa_public_key,
  });
  return expected === record.hash;
}

// ─────────────────────────────────────────────
// VERIFICATION AGE HELPERS
// ─────────────────────────────────────────────

/**
 * Determine whether the configured post-verification revocation lock is still active.
 */
export function isVerificationLocked(verified_at: ISODateTime): boolean {
  const diffDays =
    (Date.now() - new Date(verified_at).getTime()) / (1000 * 60 * 60 * 24);
  return diffDays < VERIFICATION_LOCK_DAYS;
}

/**
 * Return the number of days remaining in the post-verification revocation lock.
 */
export function verificationLockDaysRemaining(
  verified_at: ISODateTime,
): number {
  const diffDays =
    (Date.now() - new Date(verified_at).getTime()) / (1000 * 60 * 60 * 24);
  return Math.max(0, Math.ceil(VERIFICATION_LOCK_DAYS - diffDays));
}

// ─────────────────────────────────────────────
// BASE64
// ─────────────────────────────────────────────

/**
 * Encode raw bytes as standard Base64.
 */
export function bytesToBase64(bytes: Uint8Array): Base64 {
  let binary = "";
  for (let i = 0; i < bytes.length; i++)
    binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

/**
 * Decode standard Base64 into raw bytes.
 */
export function base64ToBytes(b64: Base64): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Serialize a JSON-compatible value as UTF-8 JSON and encode it as Base64.
 */
export function objectToBase64(obj: unknown): Base64 {
  return bytesToBase64(new TextEncoder().encode(JSON.stringify(obj)));
}

/**
 * Decode Base64-encoded UTF-8 JSON into a typed value. The caller remains responsible for validating the decoded shape.
 */
export function base64ToObject<T>(b64: Base64): T {
  return JSON.parse(new TextDecoder().decode(base64ToBytes(b64))) as T;
}

// ─────────────────────────────────────────────
// KEY BUNDLE HELPERS
// ─────────────────────────────────────────────

/**
 * Project a MajikKey public bundle into the signer-key structure consumed by Majik Signature.
 */
export function bundleToSignerKeys(bundle: MajikKeyPublicBundle): {
  signerId: string;
  edPublicKey: Uint8Array;
  mlDsaPublicKey: Uint8Array;
} {
  return {
    signerId: bundle.fingerprint,
    edPublicKey: base64ToBytes(bundle.ed_public_key),
    mlDsaPublicKey: base64ToBytes(bundle.ml_dsa_public_key),
  };
}

// ─────────────────────────────────────────────
// DIDIT STATUS MAPPING
// ─────────────────────────────────────────────

/**
 * Map a Didit node-level status to MajikID DiditStageStatus.
 *
 * CHANGED: Added "Expired" -> FAILED.
 * The Kyc Expired webhook sets node-level statuses to "Expired".
 * Previously this fell through to NOT_STARTED via the ?? default — wrong.
 */
export function mapNodeStatus(raw: DiditNodeStatus | string): DiditStageStatus {
  const map: Record<string, DiditStageStatus> = {
    Approved: DiditStageStatus.PASSED,
    Declined: DiditStageStatus.FAILED,
    Expired: DiditStageStatus.FAILED, // ADDED
    "In Review": DiditStageStatus.REQUIRES_REVIEW,
    "In Progress": DiditStageStatus.IN_PROGRESS,
    "Not Started": DiditStageStatus.NOT_STARTED,
  };
  return map[raw] ?? DiditStageStatus.NOT_STARTED;
}

/**
 * Map a Didit session-level status to MajikID IDStatus.
 */
export function mapSessionStatus(raw: DiditSessionStatus): IDStatus {
  const map: Record<DiditSessionStatus, IDStatus> = {
    Approved: IDStatus.ACTIVE,
    Declined: IDStatus.REVOKED,
    "In Review": IDStatus.PENDING_VERIFICATION,
    "In Progress": IDStatus.PENDING_VERIFICATION,
    "Not Started": IDStatus.PENDING_VERIFICATION,
    Abandoned: IDStatus.EXPIRED,
    Expired: IDStatus.EXPIRED,
    "Kyc Expired": IDStatus.EXPIRED,
    Resubmitted: IDStatus.PENDING_VERIFICATION,
  };
  return map[raw] ?? IDStatus.PENDING_VERIFICATION;
}

/**
 * Derive IDTier from the set of passed DiditStage values.
 *   none              → UNVERIFIED
 *   PHONE only        → BASIC
 *   ID                → VERIFIED
 *   ID+LIVENESS+FACE  → ENHANCED
 *   all 5             → TRUSTED
 */
export function deriveIDTier(passedStages: DiditStage[]): IDTier {
  const s = new Set(passedStages);
  const all5 = [
    DiditStage.ID_VERIFICATION,
    DiditStage.LIVENESS,
    DiditStage.FACE_MATCH,
    DiditStage.PHONE_VERIFICATION,
    DiditStage.IP_ANALYSIS,
  ];
  if (all5.every((stage) => s.has(stage))) return IDTier.TRUSTED;
  if (
    s.has(DiditStage.ID_VERIFICATION) &&
    s.has(DiditStage.LIVENESS) &&
    s.has(DiditStage.FACE_MATCH)
  )
    return IDTier.ENHANCED;
  if (s.has(DiditStage.ID_VERIFICATION)) return IDTier.VERIFIED;
  if (s.has(DiditStage.PHONE_VERIFICATION)) return IDTier.BASIC;
  return IDTier.UNVERIFIED;
}

/** Returns the ordered verification stages whose Didit status is PASSED. */
export function computePassedStages(didit: DiditVerification): DiditStage[] {
  const passed: DiditStage[] = [];
  if (didit.id_verification?.status === DiditStageStatus.PASSED)
    passed.push(DiditStage.ID_VERIFICATION);
  if (didit.liveness?.status === DiditStageStatus.PASSED)
    passed.push(DiditStage.LIVENESS);
  if (didit.face_match?.status === DiditStageStatus.PASSED)
    passed.push(DiditStage.FACE_MATCH);
  if (didit.phone_verification?.status === DiditStageStatus.PASSED)
    passed.push(DiditStage.PHONE_VERIFICATION);
  if (didit.ip_analysis?.status === DiditStageStatus.PASSED)
    passed.push(DiditStage.IP_ANALYSIS);
  return passed;
}

// ─────────────────────────────────────────────
// NORMALIZATION
// ─────────────────────────────────────────────

const ALPHA3_TO_ALPHA2: Record<string, CountryCode> = {
  PHL: "PH",
  USA: "US",
  ESP: "ES",
  GBR: "GB",
  AUS: "AU",
  CAN: "CA",
  DEU: "DE",
  FRA: "FR",
  ITA: "IT",
  JPN: "JP",
  KOR: "KR",
  CHN: "CN",
  IND: "IN",
  BRA: "BR",
  MEX: "MX",
  ARG: "AR",
  NLD: "NL",
  BEL: "BE",
  CHE: "CH",
  AUT: "AT",
  SWE: "SE",
  NOR: "NO",
  DNK: "DK",
  FIN: "FI",
  SGP: "SG",
  HKG: "HK",
  NZL: "NZ",
  ZAF: "ZA",
  NGA: "NG",
  KEN: "KE",
  ARE: "AE",
  SAU: "SA",
  IDN: "ID",
  MYS: "MY",
  THA: "TH",
  VNM: "VN",
  PRT: "PT",
  GRC: "GR",
  POL: "PL",
  CZE: "CZ",
  HUN: "HU",
  ROU: "RO",
  BGR: "BG",
  HRV: "HR",
  SVK: "SK",
  SVN: "SI",
  EST: "EE",
  LVA: "LV",
  LTU: "LT",
};

/**
 * Public normalize country code API.
 */
export function normalizeCountryCode(raw: string): CountryCode {
  if (!raw) return raw as CountryCode;
  if (raw.length === 2) return raw.toUpperCase() as CountryCode;
  return (ALPHA3_TO_ALPHA2[raw.toUpperCase()] ??
    raw.toUpperCase()) as CountryCode;
}

/**
 * Public normalize gender API.
 */
export function normalizeGender(raw: string): Gender {
  const upper = (raw ?? "").toUpperCase().trim();
  if (upper === "F" || upper === "FEMALE") return Gender.FEMALE;
  if (upper === "M" || upper === "MALE") return Gender.MALE;
  if (upper === "X" || upper === "NON-BINARY" || upper === "NON_BINARY")
    return Gender.NON_BINARY;
  if (upper === "PREFER_NOT_TO_SAY" || upper === "PREFER NOT TO SAY")
    return Gender.PREFER_NOT_TO_SAY;
  return Gender.OTHER;
}

/**
 * Public normalize document type API.
 */
export function normalizeDocumentType(raw: string): DocumentType {
  const lower = (raw ?? "").toLowerCase();
  if (lower.includes("passport")) return DocumentType.PASSPORT;
  if (lower.includes("identity") || lower.includes("national"))
    return DocumentType.NATIONAL_ID;
  if (
    lower.includes("driver") ||
    lower.includes("licence") ||
    lower.includes("license")
  )
    return DocumentType.DRIVERS_LICENSE;
  if (lower.includes("residence") || lower.includes("permit"))
    return DocumentType.RESIDENCE_PERMIT;
  if (lower.includes("voter")) return DocumentType.VOTER_ID;
  if (lower.includes("birth")) return DocumentType.BIRTH_CERTIFICATE;
  return DocumentType.OTHER;
}

/**
 * Normalize a phone string to E.164.
 *
 * CHANGED:
 *   - Strips "tel:" URI prefix (seen in carrier lookup data)
 *   - Cleans spaces, hyphens, parens, dots
 *   - Returns as-is if already starts with "+" (already E.164)
 *   - Does NOT fabricate a "+" prefix for ambiguous bare numbers
 */
export function normalizeToE164(phone: string): string {
  if (!phone) return phone;
  const stripped = phone.replace(/^tel:/i, "");
  const cleaned = stripped.replace(/[\s\-().]/g, "");
  if (cleaned.startsWith("+")) return cleaned;
  return cleaned;
}

// ─────────────────────────────────────────────
// DATE HELPERS
// ─────────────────────────────────────────────

/**
 * Public now API.
 */
export function now(): ISODateTime {
  return new Date().toISOString();
}

/**
 * Public unix to iso API.
 */
export function unixToISO(unix: number): ISODateTime {
  return new Date(unix * 1000).toISOString();
}

/**
 * Public is valid yyyymmdd API.
 */
export function isValidYYYYMMDD(value: string): value is YYYYMMDD {
  return /^\d{4}-\d{2}-\d{2}$/.test(value);
}

// ─────────────────────────────────────────────
// ASSERTION HELPERS
// ─────────────────────────────────────────────

/**
 * Assert that a required value is neither `null` nor `undefined`.
 */
export function assertDefined<T>(
  value: T | null | undefined,
  label: string,
): asserts value is T {
  if (value === null || value === undefined) {
    throw new MajikUniversalIDValidationError(
      `${label} is required but was ${value === null ? "null" : "undefined"}`,
      label,
    );
  }
}

/**
 * Assert that a value is a non-empty string.
 */
export function assertNonEmptyString(
  value: unknown,
  label: string,
): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new MajikUniversalIDValidationError(
      `${label} must be a non-empty string`,
      label,
    );
  }
}

/**
 * Assert that a value is a Uint8Array.
 */
export function assertUint8Array(
  value: unknown,
  label: string,
  expectedLength?: number,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new MajikUniversalIDKeyError(`${label} must be a Uint8Array`);
  }
  if (expectedLength !== undefined && value.length !== expectedLength) {
    throw new MajikUniversalIDKeyError(
      `${label} must be ${expectedLength} bytes, got ${value.length}`,
    );
  }
}

/**
 * Assert that the provided key object exposes the signing keys required by the identity.
 */
export function assertHasSigningKeys(key: {
  hasKeys(ids: readonly KeyId[]): boolean;
  fingerprint: string;
}): void {
  if (!key.hasKeys([KeyId.ED25519, KeyId.ML_DSA_87])) {
    throw new MajikUniversalIDKeyError(
      `MajikKey (fingerprint: ${key.fingerprint}) has no signing keys. ` +
        "Re-import via importFromMnemonicBackup() to enable signing.",
    );
  }
}

/**
 * Assert that a Unix timestamp falls within the allowed freshness window.
 */
export function assertTimestampFresh(
  unixTimestamp: number,
  windowSeconds = 300,
): void {
  const diff = Math.abs(Math.floor(Date.now() / 1000) - unixTimestamp);
  if (diff > windowSeconds) {
    throw new MajikUniversalIDValidationError(
      `Timestamp is stale (${diff}s old, max ${windowSeconds}s)`,
      "timestamp",
    );
  }
}

// ─────────────────────────────────────────────
// WEBHOOK HMAC VERIFICATION
// ─────────────────────────────────────────────

/**
 * Verify a Didit webhook HMAC from the raw request body string.
 *
 * ADDED: Preferred in Cloudflare Workers — verifies against the raw bytes
 * before any JSON parsing. Falls back to canonical object form, then simple.
 * Throws MajikUniversalIDWebhookSignatureError if none pass.
 */
export async function verifyWebhookSignatureRaw(
  rawBody: string,
  headers: DiditWebhookHeaders,
  secret: string,
): Promise<void> {
  assertNonEmptyString(headers["x-timestamp"], "x-timestamp header");
  assertNonEmptyString(secret, "webhook secret");

  const timestamp = parseInt(headers["x-timestamp"], 10);
  assertTimestampFresh(timestamp);

  if (headers["x-signature-v2"]) {
    // Try raw string first (avoids re-serialization risk)
    if (await _hmacSHA256Match(rawBody, headers["x-signature-v2"], secret))
      return;

    // Fallback: canonical sorted+rounded JSON object form
    try {
      const parsed = JSON.parse(rawBody) as Record<string, unknown>;
      if (await _verifyV2Object(parsed, headers["x-signature-v2"], secret))
        return;
    } catch {
      /* not valid JSON */
    }
  }

  if (headers["x-signature-simple"]) {
    try {
      const parsed = JSON.parse(rawBody) as Record<string, unknown>;
      if (await _verifySimple(parsed, headers["x-signature-simple"], secret))
        return;
    } catch {
      /* ignore */
    }
  }

  throw new MajikUniversalIDWebhookSignatureError();
}

// ── Private HMAC helpers ──────────────────────────────────────────────────

async function _verifyV2Object(
  body: Record<string, unknown>,
  signature: string,
  secret: string,
): Promise<boolean> {
  try {
    const canonical = JSON.stringify(_sortKeys(_roundFloats(body)));
    return _hmacSHA256Match(canonical, signature, secret);
  } catch {
    return false;
  }
}

async function _verifySimple(
  body: Record<string, unknown>,
  signature: string,
  secret: string,
): Promise<boolean> {
  try {
    const canonical = [
      body["timestamp"] ?? "",
      body["session_id"] ?? "",
      body["status"] ?? "",
      body["webhook_type"] ?? "",
    ].join(":");
    return _hmacSHA256Match(canonical, signature, secret);
  } catch {
    return false;
  }
}

async function _hmacSHA256Match(
  message: string,
  expected: string,
  secret: string,
): Promise<boolean> {
  try {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
    const hex = Array.from(new Uint8Array(sig))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    return _timingSafeEqual(hex, expected);
  } catch {
    return false;
  }
}

function _timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function _sortKeys(obj: unknown): unknown {
  if (Array.isArray(obj)) return obj.map(_sortKeys);
  if (obj !== null && typeof obj === "object") {
    return Object.keys(obj as object)
      .sort()
      .reduce<Record<string, unknown>>((acc, k) => {
        acc[k] = _sortKeys((obj as Record<string, unknown>)[k]);
        return acc;
      }, {});
  }
  return obj;
}

/**
 * Round non-integer floats to 4 decimal places for Didit V2 canonical form.
 *
 * CHANGED: Previous implementation checked `obj % 1 === 0` which is always
 * true for integers and never triggers rounding. The correct condition is
 * `!Number.isInteger(obj)` — only round numbers that have a fractional part.
 */
function _roundFloats(obj: unknown): unknown {
  if (Array.isArray(obj)) return obj.map(_roundFloats);
  if (obj !== null && typeof obj === "object") {
    return Object.fromEntries(
      Object.entries(obj as object).map(([k, v]) => [k, _roundFloats(v)]),
    );
  }
  if (typeof obj === "number" && !Number.isInteger(obj)) {
    return Math.round(obj * 10000) / 10000;
  }
  return obj;
}

/**
 * Signing-key-only key material — the subset of MajikKeyPublicBundle that
 * actually appears inside a MajikSignatureJSON envelope (signerEdPublicKey /
 * signerMlDsaPublicKey). X25519 / ML-KEM are intentionally excluded: they're
 * encryption-role keys, never embedded in a signature, and already covered
 * separately by computeIDHash/verifyIDHash on the MUID row itself.
 */
export interface SigningKeyMaterial {
  ed_public_key: Base64;
  ml_dsa_public_key: Base64;
}

/**
 * Compute the stable hash commitment for a public signing-key bundle.
 */
export function computeBundleHash(keys: SigningKeyMaterial): SHA3_512Hash {
  const canonical = [keys.ed_public_key, keys.ml_dsa_public_key].join(":");
  return computeSHA3_512(canonical);
}

/**
 * Convert a MajikKey public bundle into canonical key material used by the generation ledger.
 */
export function bundleToSigningKeyMaterial(
  bundle: MajikKeyPublicBundle,
): SigningKeyMaterial {
  return {
    ed_public_key: bundle.ed_public_key,
    ml_dsa_public_key: bundle.ml_dsa_public_key,
  };
}

/**
 * Extract public signer-key material from a serialized Majik Signature record.
 */
export function signatureToSigningKeyMaterial(sig: {
  signerEdPublicKey: Base64;
  signerMlDsaPublicKey: Base64;
}): SigningKeyMaterial {
  return {
    ed_public_key: sig.signerEdPublicKey,
    ml_dsa_public_key: sig.signerMlDsaPublicKey,
  };
}

/**
 * Validate and normalize an ISO 8601 date-time string.
 */
export function normalizeISODateTime(value: string): ISODateTime {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    throw new MajikUniversalIDValidationError(
      `Invalid ISO 8601 timestamp: ${value}`,
      "timestamp",
    );
  }

  return date.toISOString();
}
