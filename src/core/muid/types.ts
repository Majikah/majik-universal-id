/**
 * MUID v1 logical and CBOR-native protocol types.
 * These are independent of the MajikUniversalID domain class.
 */
import type { MajikEnvelopeJSON } from "@majikah/majik-envelope";

export interface MUIDPublicKeyEntryJSON {
  id: string;
  /** Base64-encoded raw public key. */
  publicKey: string;
}

export interface MUIDSigningKeyJSON {
  version: 1;
  /** Base64-encoded 32-byte SHA-256 fingerprint. */
  fingerprint: string;
  keysVersion: number;
  keys: MUIDPublicKeyEntryJSON[];
}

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

/** plaintext is deliberately excluded from an artifact's private-info envelope. */
export type MUIDPrivateInfoJSON = Omit<MajikEnvelopeJSON, "plaintext">;

export interface MajikUniversalIDMUIDDocumentJSON {
  version: 1;
  id: string;
  signing_key: MUIDSigningKeyJSON;
  signature: MUIDCompactSignatureJSON;
  private_info?: MUIDPrivateInfoJSON;
}

// ─── CBOR-native wire structures ────────────────────────────────────────────

export interface MUIDPublicKeyEntryCBOR {
  id: string;
  /** Raw key material, encoded as a CBOR byte string. */
  publicKey: Uint8Array;
}

export interface MUIDSigningKeyCBOR {
  version: 1;
  fingerprint: Uint8Array;
  keysVersion: number;
  keys: MUIDPublicKeyEntryCBOR[];
}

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

export interface MUIDEnvelopeSinglePayloadCBOR {
  iv: Uint8Array;
  ciphertext: Uint8Array;
  mlKemCipherText: Uint8Array;
}

export interface MUIDEnvelopeGroupKeyCBOR {
  fingerprint: Uint8Array;
  mlKemCipherText: Uint8Array;
  encryptedAesKey: Uint8Array;
}

export interface MUIDEnvelopeGroupPayloadCBOR {
  iv: Uint8Array;
  ciphertext: Uint8Array;
  keys: MUIDEnvelopeGroupKeyCBOR[];
}

export type MUIDEnvelopePayloadCBOR =
  | MUIDEnvelopeSinglePayloadCBOR
  | MUIDEnvelopeGroupPayloadCBOR;

export interface MUIDEnvelopeCBOR {
  version: 3;
  fingerprint: Uint8Array;
  payload: MUIDEnvelopePayloadCBOR;
}

export interface MajikUniversalIDMUIDCBOR {
  version: 1;
  id: string;
  signing_key: MUIDSigningKeyCBOR;
  signature: MUIDCompactSignatureCBOR;
  private_info?: MUIDEnvelopeCBOR;
}

/** File extends Blob; Uint8Array includes Node Buffer instances. */
export type MUIDFileLike = Blob | Uint8Array | ArrayBuffer;
