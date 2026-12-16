/**
 * MUID v1 logical and CBOR-native protocol types.
 * These are independent of the MajikUniversalID domain class.
 */
import type { MajikEnvelopeV3JSON } from "@majikah/majik-envelope";
import type { KeyId } from "@majikah/majik-key";

/**
 * One namespaced public-key entry in the JSON representation of a MUID document.
 */
export interface MUIDPublicKeyEntryJSON {
  id: KeyId;
  /** Base64-encoded raw public key. */
  publicKey: string;
}

/**
 * Detached public key returned by the MUID inspection APIs.
 *
 * The key material is raw bytes, matching Majik Key's getPublicKey() API.
 */
export interface MUIDPublicKey {
  readonly id: KeyId;
  readonly publicKey: Uint8Array;
}

/**
 * Versioned public-key set included in a MUID document. Its fingerprint binds the set to the Majik Key identity.
 */
export interface MUIDSigningKeyJSON {
  version: 1;
  /** Base64-encoded 32-byte SHA-256 fingerprint. */
  fingerprint: string;
  keysVersion: number;
  keys: MUIDPublicKeyEntryJSON[];
}

/**
 * Compact hybrid Majik Signature attestation in JSON-compatible form.
 */
export interface MUIDCompactSignatureJSON {
  v: 1;
  signerId: string;
  contentHash: string;
  contentType?: string;
  timestamp: string;
  edSignature: string;
  mlDsaSignature: string;
  allowlistHash?: string;
  validUntil?: string;
  versionChainHash?: string;
  sessionContextHash?: string;
}

/** plaintext is deliberately excluded from a legacy V3 private-info envelope. */
export type MUIDPrivateInfoJSON = Omit<MajikEnvelopeV3JSON, "plaintext">;

/** Current MJKMSG V1 envelope stored as exact binary bytes in canonical Base64 JSON. */
export interface MJKMSGV1PrivateInfoJSON {
  readonly format: "mjkmsg-v1";
  readonly bytes: string;
}

/** Private-info envelope formats accepted by MUID container V1 and V2. */
export type MUIDPrivateInfoEnvelopeJSON =
  | MUIDPrivateInfoJSON
  | MJKMSGV1PrivateInfoJSON;

/** MJKMSG V1 is retained as raw bytes inside the MUID CBOR payload. */
export interface MJKMSGV1PrivateInfoCBOR {
  format: "mjkmsg-v1";
  bytes: Uint8Array;
}

/** CBOR-native representation of all supported private-info versions. */
export type MUIDPrivateInfoCBOR =
  | MUIDEnvelopeCBOR
  | MJKMSGV1PrivateInfoCBOR;

/**
 * Logical JSON form of the MUID payload before conversion to CBOR-native byte strings.
 */
export interface MajikUniversalIDMUIDCanonicalJSON {
  version: 1;
  id: string;
  signing_key: MUIDSigningKeyJSON;
  signature: MUIDCompactSignatureJSON;
  private_info?: MUIDPrivateInfoEnvelopeJSON;
}

// ─── CBOR-native wire structures ────────────────────────────────────────────

/**
 * Namespaced public-key entry using raw CBOR byte-string key material.
 */
export interface MUIDPublicKeyEntryCBOR {
  id: KeyId;
  /** Raw key material, encoded as a CBOR byte string. */
  publicKey: Uint8Array;
}

/**
 * CBOR-native representation of a versioned namespaced public-key set.
 */
export interface MUIDSigningKeyCBOR {
  version: 1;
  fingerprint: Uint8Array;
  keysVersion: number;
  keys: MUIDPublicKeyEntryCBOR[];
}

/**
 * CBOR-native compact hybrid signature representation.
 */
export interface MUIDCompactSignatureCBOR {
  v: 1;
  signerId: Uint8Array;
  contentHash: Uint8Array;
  contentType?: string;
  timestamp: string;
  edSignature: Uint8Array;
  /** FIPS 204 ML-DSA-87 signature: 4,627 bytes. */
  mlDsaSignature: Uint8Array;
  allowlistHash?: Uint8Array;
  validUntil?: string;
  versionChainHash?: Uint8Array;
  sessionContextHash?: Uint8Array;
}

/**
 * Single-recipient encrypted envelope payload encoded with CBOR byte strings.
 */
export interface MUIDEnvelopeSinglePayloadCBOR {
  iv: Uint8Array;
  ciphertext: Uint8Array;
  mlKemCipherText: Uint8Array;
}

/**
 * Recipient-specific wrapped-key entry within a group-encrypted envelope.
 */
export interface MUIDEnvelopeGroupKeyCBOR {
  fingerprint: Uint8Array;
  mlKemCipherText: Uint8Array;
  encryptedAesKey: Uint8Array;
}

/**
 * Group-recipient envelope payload containing shared ciphertext and per-recipient wrapped keys.
 */
export interface MUIDEnvelopeGroupPayloadCBOR {
  iv: Uint8Array;
  ciphertext: Uint8Array;
  keys: MUIDEnvelopeGroupKeyCBOR[];
}

/**
 * Union of supported single-recipient and group-recipient MajikEnvelope payload forms.
 */
export type MUIDEnvelopePayloadCBOR =
  | MUIDEnvelopeSinglePayloadCBOR
  | MUIDEnvelopeGroupPayloadCBOR;

/**
 * CBOR-native representation of an encrypted MajikEnvelope v3 value.
 */
export interface MUIDEnvelopeCBOR {
  version: 3;
  fingerprint: Uint8Array;
  payload: MUIDEnvelopePayloadCBOR;
}

/**
 * Root CBOR-native MUID payload structure.
 */
export interface MajikUniversalIDMUIDCBOR {
  version: 1;
  id: string;
  signing_key: MUIDSigningKeyCBOR;
  signature: MUIDCompactSignatureCBOR;
  private_info?: MUIDPrivateInfoCBOR;
}

/** File extends Blob; Uint8Array includes Node Buffer instances. */
export type MUIDFileLike = Blob | Uint8Array | ArrayBuffer;
