/**
 * Logical and CBOR-native types for the MUID protocol V2 artifact.
 *
 * JSON uses canonical Base64 for public-key bytes. Majik Signature V2 owns
 * its signature-record JSON and CBOR schemas; MUID embeds its CBOR bytes.
 */
import type { KeyId } from "@majikah/majik-key";
import type {
  MajikSignatureV2JSON,
  ExpectedSignerV2,
  VerificationResultV2,
} from "@majikah/majik-signature";
import type {
  MUIDPrivateInfoJSON,
  MUIDEnvelopeCBOR,
} from "../v1/muid/types.js";
import type {
  MUIDPrivateInfoEnvelopeJSON,
  MJKMSGV1PrivateInfoJSON,
} from "../../core/schema.js";

/** JSON representation of one namespaced public-key registry entry. The key bytes use canonical padded Base64. */
export interface MUIDV2PublicKeyEntryJSON {
  id: KeyId;
  /** Canonical padded Base64-encoded raw public-key bytes. */
  publicKey: string;
}

/** Decoded public-key registry entry with detached raw key bytes. */
export interface MUIDV2PublicKey {
  readonly id: KeyId;
  readonly publicKey: Uint8Array;
}

/** V2 key-set schema. Its revision is independent from the schema version. */
export interface MUIDV2SigningKeyJSON {
  version: 2;
  /** Base64-encoded SHA-256 fingerprint of the classic X25519 identity key. */
  fingerprint: string;
  /** Positive uint32 revision incremented by signed key-set changes. */
  keysVersion: number;
  /** Registered Majik Key public-key namespaces, including the signer keys. */
  keys: MUIDV2PublicKeyEntryJSON[];
}

/**
 * Immutable identity coordinates included in the V2 identity commitment.
 * These bind the key registry to the actual account and tenant ownership.
 */
export interface MUIDV2IdentityClaims {
  userId: string;
  accountId: string;
  username: string | null;
  createdAt: string;
}

/**
 * MUID V2 document before CBOR conversion.
 *
 * The identity attestation is a complete Majik Signature V2 record. Its
 * contentHash commits to the claims, key registry, and encrypted private
 * envelope through buildMUIDV2IdentityTranscript().
 */
export interface MajikUniversalIDMUIDV2JSON extends MUIDV2IdentityClaims {
  version: 2;
  id: string;
  signingKey: MUIDV2SigningKeyJSON;
  signature: MajikSignatureV2JSON;
  /** Optional versioned encrypted private information; plaintext is forbidden. */
  privateInfo?: MUIDPrivateInfoEnvelopeJSON;
}

/** Unsigned fields included in the canonical identity transcript. */
export type MUIDV2IdentityInput = Pick<
  MajikUniversalIDMUIDV2JSON,
  "id" | "userId" | "accountId" | "username" | "createdAt" | "signingKey" | "privateInfo"
>;

/** CBOR-native namespaced key entry. */
export interface MUIDV2PublicKeyEntryCBOR {
  id: KeyId;
  publicKey: Uint8Array;
}

/** CBOR-native MUID V2 key-set registry with a raw fingerprint and raw public-key byte strings. */
export interface MUIDV2SigningKeyCBOR {
  version: 2;
  fingerprint: Uint8Array;
  keysVersion: number;
  keys: MUIDV2PublicKeyEntryCBOR[];
}

/** Root CBOR payload; signature is an opaque, independently validated CBOR byte string. */
export interface MJKMSGV1PrivateInfoCBOR {
  format: "mjkmsg-v1";
  /** Exact native MJKMSG V1 bytes, encoded as a CBOR byte string. */
  bytes: Uint8Array;
}

/** Historical MJKMSG V3 or current MJKMSG V1 private-info CBOR representation. */
export type MUIDV2PrivateInfoCBOR = MUIDEnvelopeCBOR | MJKMSGV1PrivateInfoCBOR;

export interface MajikUniversalIDMUIDV2CBOR extends MUIDV2IdentityClaims {
  version: 2;
  id: string;
  signingKey: MUIDV2SigningKeyCBOR;
  signature: Uint8Array;
  privateInfo?: MUIDV2PrivateInfoCBOR;
}

export type {
  ExpectedSignerV2,
  VerificationResultV2,
  MajikSignatureV2JSON,
  MUIDPrivateInfoJSON,
};
