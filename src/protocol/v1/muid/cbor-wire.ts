/**
 * Conversion between MUID's logical JSON representation and CBOR-native
 * structures. Structural validation is separate from cryptographic trust.
 */
import { MajikEnvelope, computeMJKMSGV1KemPublicKeyFingerprint } from "@majikah/majik-envelope";
import type { MajikEnvelopeV3JSON } from "@majikah/majik-envelope";
import { KeyId } from "@majikah/majik-key";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  MAX_MUID_CIPHERTEXT_BYTES,
  MAX_MUID_ENVELOPE_RECIPIENTS,
  MAX_MUID_PAYLOAD_BYTES,
  MAX_MUID_KEYS,
  MAX_MUID_KEY_ID_CHARS,
  MAX_MUID_PUBLIC_KEY_BYTES,
  MUID_AES_GCM_TAG_BYTES,
  MUID_ED25519_PUBLIC_KEY_BYTES,
  MUID_ED25519_SIGNATURE_BYTES,
  MUID_ENCRYPTED_AES_KEY_BYTES,
  MUID_ENVELOPE_IV_BYTES,
  MUID_FINGERPRINT_BYTES,
  MUID_ML_DSA_87_PUBLIC_KEY_BYTES,
  MUID_ML_DSA_87_SIGNATURE_BYTES,
  MUID_ML_KEM_768_CIPHERTEXT_BYTES,
  MUID_ML_KEM_768_PUBLIC_KEY_BYTES,
  MUID_PAYLOAD_VERSION,
  MUID_SHA256_BYTES,
  MAX_MUID_CONTENT_TYPE_CHARS,
  MAX_MUID_IDENTITY_FIELD_CHARS,
  MUID_X25519_PUBLIC_KEY_BYTES,
} from "./constants.js";
import type {
  MajikUniversalIDMUIDCBOR,
  MajikUniversalIDMUIDCanonicalJSON,
  MUIDCompactSignatureCBOR,
  MUIDCompactSignatureJSON,
  MUIDEnvelopeCBOR,
  MUIDEnvelopeGroupPayloadCBOR,
  MUIDEnvelopePayloadCBOR,
  MUIDEnvelopeSinglePayloadCBOR,
  MUIDPrivateInfoJSON,
  MUIDPrivateInfoEnvelopeJSON,
  MUIDPrivateInfoCBOR,
  MJKMSGV1PrivateInfoJSON,
  MUIDPublicKeyEntryCBOR,
  MUIDPublicKeyEntryJSON,
  MUIDSigningKeyCBOR,
  MUIDSigningKeyJSON,
} from "./types.js";

const BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

const KNOWN_PUBLIC_KEY_LENGTHS: Readonly<Record<string, number>> = {
  "classic:x25519": MUID_X25519_PUBLIC_KEY_BYTES,
  "classic:ed25519": MUID_ED25519_PUBLIC_KEY_BYTES,
  "pq:ml-kem-768": MUID_ML_KEM_768_PUBLIC_KEY_BYTES,
  "pq:ml-dsa-87": MUID_ML_DSA_87_PUBLIC_KEY_BYTES,
};

const REQUIRED_CORE_KEYS = [
  "classic:x25519",
  "classic:ed25519",
  "pq:ml-kem-768",
  "pq:ml-dsa-87",
] as const;

function asRecord(value: unknown, path: string): Record<string, unknown> {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    value instanceof Uint8Array ||
    value instanceof ArrayBuffer
  ) {
    throw new TypeError(path + " must be a CBOR map/object");
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(path + " must be a plain CBOR map/object");
  }
  const keys = Reflect.ownKeys(value);
  if (keys.some((key) => typeof key !== "string")) {
    throw new TypeError(path + " must not contain symbol keys");
  }
  for (const key of keys as string[]) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
      throw new TypeError(
        path + "." + key + " must be an enumerable data property",
      );
    }
  }
  return value as Record<string, unknown>;
}

function assertOnlyKeys(
  record: Record<string, unknown>,
  path: string,
  allowed: readonly string[],
): void {
  const permitted = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (!permitted.has(key)) {
      throw new TypeError(path + " contains unsupported field: " + key);
    }
  }
}

function requiredString(
  value: unknown,
  path: string,
  maxLength = 4096,
): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLength
  ) {
    throw new TypeError(
      path +
        " must be a non-empty string of at most " +
        maxLength +
        " characters",
    );
  }
  return value;
}

function requiredVersionOne(value: unknown, path: string): void {
  if (value !== 1) throw new TypeError(path + " must be version 1");
}

function requiredSafeText(
  value: unknown,
  path: string,
  maxLength: number,
): string {
  const result = requiredString(value, path, maxLength);
  if (/[\u0000-\u001f\u007f]/.test(result)) {
    throw new TypeError(path + " must not contain control characters");
  }
  return result;
}

function requiredTimestamp(value: unknown, path: string): string {
  const result = requiredSafeText(value, path, 64);
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(
      result,
    ) ||
    Number.isNaN(Date.parse(result))
  ) {
    throw new TypeError(path + " must be a valid ISO 8601 timestamp");
  }
  return result;
}

function requiredPositiveInteger(value: unknown, path: string): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 1 ||
    value > 0xffffffff
  ) {
    throw new TypeError(path + " must be a positive uint32 integer");
  }
  return value;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bytesFromBase64(
  value: unknown,
  path: string,
  expectedLength?: number,
  minimumLength?: number,
  maximumLength = MAX_MUID_CIPHERTEXT_BYTES,
): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > Math.ceil((maximumLength * 4) / 3) + 4 ||
    !BASE64_PATTERN.test(value)
  ) {
    throw new TypeError(path + " must be a valid Base64 string");
  }

  let decoded: string;
  try {
    decoded = atob(value);
  } catch (error) {
    throw new TypeError(path + " is not valid Base64", { cause: error });
  }

  const bytes = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i++) {
    bytes[i] = decoded.charCodeAt(i);
  }

  if (bytesToBase64(bytes) !== value) {
    throw new TypeError(path + " must use canonical padded Base64");
  }
  if (expectedLength !== undefined && bytes.length !== expectedLength) {
    throw new TypeError(
      path + " must be " + expectedLength + " bytes; received " + bytes.length,
    );
  }
  if (minimumLength !== undefined && bytes.length < minimumLength) {
    throw new TypeError(path + " must be at least " + minimumLength + " bytes");
  }
  if (bytes.length > maximumLength) {
    throw new TypeError(path + " exceeds the maximum supported byte length");
  }
  return bytes;
}

function bytesFromCBOR(
  value: unknown,
  path: string,
  expectedLength?: number,
  minimumLength?: number,
  maximumLength = MAX_MUID_CIPHERTEXT_BYTES,
): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(path + " must be a CBOR byte string");
  }
  if (expectedLength !== undefined && value.byteLength !== expectedLength) {
    throw new TypeError(
      path +
        " must be " +
        expectedLength +
        " bytes; received " +
        value.byteLength,
    );
  }
  if (minimumLength !== undefined && value.byteLength < minimumLength) {
    throw new TypeError(path + " must be at least " + minimumLength + " bytes");
  }
  if (value.byteLength > maximumLength) {
    throw new TypeError(path + " exceeds the maximum supported byte length");
  }
  return Uint8Array.from(value);
}

function base64FromCBOR(
  value: unknown,
  path: string,
  expectedLength?: number,
  minimumLength?: number,
  maximumLength = MAX_MUID_CIPHERTEXT_BYTES,
): string {
  return bytesToBase64(
    bytesFromCBOR(value, path, expectedLength, minimumLength, maximumLength),
  );
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// ─── Namespaced public key set ───────────────────────────────────────────────

const MAJIK_KEY_IDS = new Set<string>(Object.values(KeyId));

function requiredKeyId(value: unknown, path: string): KeyId {
  const id = requiredSafeText(value, path, MAX_MUID_KEY_ID_CHARS);
  if (!MAJIK_KEY_IDS.has(id)) {
    throw new TypeError(
      path + " must be a registered @majikah/majik-key KeyId namespace",
    );
  }
  return id as KeyId;
}

function publicKeyEntryToCBOR(
  entry: MUIDPublicKeyEntryJSON,
): MUIDPublicKeyEntryCBOR {
  const entryRecord = asRecord(entry, "signing_key.keys[]");
  assertOnlyKeys(entryRecord, "signing_key.keys[]", ["id", "publicKey"]);
  const id = requiredKeyId(
    entryRecord.id,
    "signing_key.keys[].id",
  );

  const publicKey = bytesFromBase64(
    entryRecord.publicKey,
    "signing_key.keys[].publicKey",
    KNOWN_PUBLIC_KEY_LENGTHS[id],
    undefined,
    MAX_MUID_PUBLIC_KEY_BYTES,
  );
  return { id, publicKey };
}

/**
 * Convert a JSON-compatible namespaced signing-key set into its validated CBOR-native representation.
 *
 * @param input - JSON key-set document.
 * @returns Normalized key set containing raw byte strings.
 */
export function signingKeyToCBOR(
  signingKey: MUIDSigningKeyJSON,
): MUIDSigningKeyCBOR {
  const signingKeyRecord = asRecord(signingKey, "signing_key");
  assertOnlyKeys(signingKeyRecord, "signing_key", [
    "version",
    "fingerprint",
    "keysVersion",
    "keys",
  ]);
  requiredVersionOne(signingKeyRecord.version, "signing_key.version");

  const fingerprint = bytesFromBase64(
    signingKeyRecord.fingerprint,
    "signing_key.fingerprint",
    MUID_FINGERPRINT_BYTES,
  );
  const keysVersion = requiredPositiveInteger(
    signingKeyRecord.keysVersion,
    "signing_key.keysVersion",
  );

  if (
    !Array.isArray(signingKeyRecord.keys) ||
    signingKeyRecord.keys.length === 0 ||
    signingKeyRecord.keys.length > MAX_MUID_KEYS
  ) {
    throw new TypeError(
      "signing_key.keys must contain between 1 and " +
        MAX_MUID_KEYS +
        " entries",
    );
  }

  const keys = signingKeyRecord.keys.map(publicKeyEntryToCBOR);
  const seen = new Set<string>();
  for (const key of keys) {
    if (seen.has(key.id)) {
      throw new TypeError("Duplicate signing key identifier: " + key.id);
    }
    seen.add(key.id);
  }

  for (const requiredId of REQUIRED_CORE_KEYS) {
    if (!seen.has(requiredId)) {
      throw new TypeError("Missing required MUID v1 key: " + requiredId);
    }
  }

  const x25519 = keys.find((entry) => entry.id === "classic:x25519")!;
  const derivedFingerprint = sha256(x25519.publicKey);
  if (bytesToBase64(derivedFingerprint) !== bytesToBase64(fingerprint)) {
    throw new TypeError(
      "signing_key.fingerprint must be the SHA-256 fingerprint of classic:x25519",
    );
  }

  // Key entry order is semantic-free and normalized for reproducible output.
  keys.sort((a, b) => compareText(a.id, b.id));
  return { version: 1, fingerprint, keysVersion, keys };
}

/**
 * Validate and convert a CBOR-native namespaced signing-key set to its JSON-compatible form.
 *
 * @param input - Decoded CBOR value.
 * @returns Normalized key-set JSON.
 */
export function signingKeyFromCBOR(input: unknown): MUIDSigningKeyJSON {
  const obj = asRecord(input, "signing_key");
  assertOnlyKeys(obj, "signing_key", [
    "version",
    "fingerprint",
    "keysVersion",
    "keys",
  ]);
  requiredVersionOne(obj.version, "signing_key.version");
  if (!Array.isArray(obj.keys)) {
    throw new TypeError("signing_key.keys must be an array");
  }

  const keys = obj.keys.map((item, index) => {
    const entry = asRecord(item, "signing_key.keys[" + index + "]");
    assertOnlyKeys(entry, "signing_key.keys[" + index + "]", [
      "id",
      "publicKey",
    ]);
    return {
      id: requiredKeyId(
        entry.id,
        "signing_key.keys[" + index + "].id",
      ),
      publicKey: base64FromCBOR(
        entry.publicKey,
        "signing_key.keys[" + index + "].publicKey",
        undefined,
        undefined,
        MAX_MUID_PUBLIC_KEY_BYTES,
      ),
    };
  });

  const result: MUIDSigningKeyJSON = {
    version: 1,
    fingerprint: base64FromCBOR(
      obj.fingerprint,
      "signing_key.fingerprint",
      MUID_FINGERPRINT_BYTES,
    ),
    keysVersion: requiredPositiveInteger(
      obj.keysVersion,
      "signing_key.keysVersion",
    ),
    keys,
  };

  signingKeyToCBOR(result);
  return {
    ...result,
    keys: [...result.keys].sort((a, b) => compareText(a.id, b.id)),
  };
}

// ─── Compact Majik Signature ────────────────────────────────────────────────

/**
 * Convert a JSON-compatible compact hybrid signature into a CBOR-native structure with raw byte strings.
 *
 * @param input - Compact signature in JSON form.
 * @returns CBOR-native compact signature.
 */
export function compactSignatureToCBOR(
  signature: MUIDCompactSignatureJSON,
): MUIDCompactSignatureCBOR {
  const signatureRecord = asRecord(signature, "signature");
  assertOnlyKeys(signatureRecord, "signature", [
    "v",
    "signerId",
    "contentHash",
    "contentType",
    "timestamp",
    "edSignature",
    "mlDsaSignature",
    "allowlistHash",
    "validUntil",
    "versionChainHash",
    "sessionContextHash",
  ]);
  requiredVersionOne(signatureRecord.v, "signature.v");

  return {
    v: 1,
    signerId: bytesFromBase64(
      signatureRecord.signerId,
      "signatureRecord.signerId",
      MUID_FINGERPRINT_BYTES,
    ),
    contentHash: bytesFromBase64(
      signatureRecord.contentHash,
      "signatureRecord.contentHash",
      MUID_SHA256_BYTES,
    ),
    ...(signatureRecord.contentType !== undefined
      ? {
          contentType: requiredSafeText(
            signatureRecord.contentType,
            "signature.contentType",
            MAX_MUID_CONTENT_TYPE_CHARS,
          ),
        }
      : {}),
    timestamp: requiredTimestamp(
      signatureRecord.timestamp,
      "signature.timestamp",
    ),
    edSignature: bytesFromBase64(
      signatureRecord.edSignature,
      "signature.edSignature",
      MUID_ED25519_SIGNATURE_BYTES,
    ),
    mlDsaSignature: bytesFromBase64(
      signatureRecord.mlDsaSignature,
      "signature.mlDsaSignature",
      MUID_ML_DSA_87_SIGNATURE_BYTES,
    ),
    ...(signatureRecord.allowlistHash !== undefined
      ? {
          allowlistHash: bytesFromBase64(
            signatureRecord.allowlistHash,
            "signature.allowlistHash",
            MUID_SHA256_BYTES,
          ),
        }
      : {}),
    ...(signatureRecord.validUntil !== undefined
      ? {
          validUntil: requiredTimestamp(
            signatureRecord.validUntil,
            "signature.validUntil",
          ),
        }
      : {}),
    ...(signatureRecord.versionChainHash !== undefined
      ? {
          versionChainHash: bytesFromBase64(
            signatureRecord.versionChainHash,
            "signature.versionChainHash",
            MUID_SHA256_BYTES,
          ),
        }
      : {}),
    ...(signatureRecord.sessionContextHash !== undefined
      ? {
          sessionContextHash: bytesFromBase64(
            signatureRecord.sessionContextHash,
            "signature.sessionContextHash",
            MUID_SHA256_BYTES,
          ),
        }
      : {}),
  };
}

/**
 * Validate and convert a CBOR-native compact signature into JSON-compatible Base64 fields.
 *
 * @param input - Decoded CBOR value.
 * @returns Compact signature JSON.
 */
export function compactSignatureFromCBOR(
  input: unknown,
): MUIDCompactSignatureJSON {
  const obj = asRecord(input, "signature");
  assertOnlyKeys(obj, "signature", [
    "v",
    "signerId",
    "contentHash",
    "contentType",
    "timestamp",
    "edSignature",
    "mlDsaSignature",
    "allowlistHash",
    "validUntil",
    "versionChainHash",
    "sessionContextHash",
  ]);
  requiredVersionOne(obj.v, "signature.v");

  const result: MUIDCompactSignatureJSON = {
    v: 1,
    signerId: base64FromCBOR(
      obj.signerId,
      "signature.signerId",
      MUID_FINGERPRINT_BYTES,
    ),
    contentHash: base64FromCBOR(
      obj.contentHash,
      "signature.contentHash",
      MUID_SHA256_BYTES,
    ),
    timestamp: requiredTimestamp(obj.timestamp, "signature.timestamp"),
    edSignature: base64FromCBOR(
      obj.edSignature,
      "signature.edSignature",
      MUID_ED25519_SIGNATURE_BYTES,
    ),
    mlDsaSignature: base64FromCBOR(
      obj.mlDsaSignature,
      "signature.mlDsaSignature",
      MUID_ML_DSA_87_SIGNATURE_BYTES,
    ),
  };

  const contentType =
    obj.contentType === undefined
      ? undefined
      : requiredSafeText(
          obj.contentType,
          "signature.contentType",
          MAX_MUID_CONTENT_TYPE_CHARS,
        );
  const validUntil =
    obj.validUntil === undefined
      ? undefined
      : requiredTimestamp(obj.validUntil, "signature.validUntil");
  if (contentType !== undefined) result.contentType = contentType;
  if (validUntil !== undefined) result.validUntil = validUntil;

  for (const field of [
    "allowlistHash",
    "versionChainHash",
    "sessionContextHash",
  ] as const) {
    if (obj[field] !== undefined) {
      result[field] = base64FromCBOR(
        obj[field],
        "signature." + field,
        MUID_SHA256_BYTES,
      );
    }
  }

  compactSignatureToCBOR(result);
  return result;
}

// ─── MajikEnvelope v3 ────────────────────────────────────────────────────────

function envelopePayloadToCBOR(
  input: MajikEnvelopeV3JSON["payload"],
): MUIDEnvelopePayloadCBOR {
  const payload = asRecord(input, "private_info.payload");
  const iv = bytesFromBase64(
    payload.iv,
    "private_info.payload.iv",
    MUID_ENVELOPE_IV_BYTES,
  );
  const ciphertext = bytesFromBase64(
    payload.ciphertext,
    "private_info.payload.ciphertext",
    undefined,
    MUID_AES_GCM_TAG_BYTES,
  );

  const hasSingle = typeof payload.mlKemCipherText === "string";
  const hasGroup = Array.isArray(payload.keys);
  if (hasSingle === hasGroup) {
    throw new TypeError(
      "private_info.payload must be either single-recipient or group payload",
    );
  }
  if (hasSingle) {
    assertOnlyKeys(payload, "private_info.payload", [
      "iv",
      "ciphertext",
      "mlKemCipherText",
    ]);
    return {
      iv,
      ciphertext,
      mlKemCipherText: bytesFromBase64(
        payload.mlKemCipherText,
        "private_info.payload.mlKemCipherText",
        MUID_ML_KEM_768_CIPHERTEXT_BYTES,
      ),
    } satisfies MUIDEnvelopeSinglePayloadCBOR;
  }

  assertOnlyKeys(payload, "private_info.payload", ["iv", "ciphertext", "keys"]);
  const entries = payload.keys as unknown[];
  if (entries.length === 0 || entries.length > MAX_MUID_ENVELOPE_RECIPIENTS) {
    throw new TypeError(
      "private_info.payload.keys must contain between 1 and " +
        MAX_MUID_ENVELOPE_RECIPIENTS +
        " recipients",
    );
  }

  const keys = entries.map((entry, index) => {
    const item = asRecord(entry, "private_info.payload.keys[" + index + "]");
    assertOnlyKeys(item, "private_info.payload.keys[" + index + "]", [
      "fingerprint",
      "mlKemCipherText",
      "encryptedAesKey",
    ]);
    return {
      fingerprint: bytesFromBase64(
        item.fingerprint,
        "private_info.payload.keys[" + index + "].fingerprint",
        MUID_FINGERPRINT_BYTES,
      ),
      mlKemCipherText: bytesFromBase64(
        item.mlKemCipherText,
        "private_info.payload.keys[" + index + "].mlKemCipherText",
        MUID_ML_KEM_768_CIPHERTEXT_BYTES,
      ),
      encryptedAesKey: bytesFromBase64(
        item.encryptedAesKey,
        "private_info.payload.keys[" + index + "].encryptedAesKey",
        MUID_ENCRYPTED_AES_KEY_BYTES,
      ),
    };
  });

  const recipientFingerprints = entries.map((entry) => {
    const item = asRecord(entry, "private_info.payload.keys[]");
    return requiredString(
      item.fingerprint,
      "private_info.payload.keys[].fingerprint",
      128,
    );
  });
  if (new Set(recipientFingerprints).size !== recipientFingerprints.length) {
    throw new TypeError("Duplicate private-info envelope recipient");
  }

  keys.sort((a, b) =>
    compareText(bytesToBase64(a.fingerprint), bytesToBase64(b.fingerprint)),
  );
  return { iv, ciphertext, keys } satisfies MUIDEnvelopeGroupPayloadCBOR;
}

function envelopePayloadFromCBOR(input: unknown): MajikEnvelopeV3JSON["payload"] {
  const obj = asRecord(input, "private_info.payload");
  const hasSingle = obj.mlKemCipherText !== undefined;
  const hasGroup = obj.keys !== undefined;
  if (hasSingle === hasGroup) {
    throw new TypeError(
      "private_info.payload must be either single-recipient or group payload",
    );
  }
  assertOnlyKeys(
    obj,
    "private_info.payload",
    hasSingle
      ? ["iv", "ciphertext", "mlKemCipherText"]
      : ["iv", "ciphertext", "keys"],
  );

  const iv = base64FromCBOR(
    obj.iv,
    "private_info.payload.iv",
    MUID_ENVELOPE_IV_BYTES,
  );
  const ciphertext = base64FromCBOR(
    obj.ciphertext,
    "private_info.payload.ciphertext",
    undefined,
    MUID_AES_GCM_TAG_BYTES,
  );

  if (hasSingle === hasGroup) {
    throw new TypeError(
      "private_info.payload must be either single-recipient or group payload",
    );
  }

  if (hasSingle) {
    return {
      iv,
      ciphertext,
      mlKemCipherText: base64FromCBOR(
        obj.mlKemCipherText,
        "private_info.payload.mlKemCipherText",
        MUID_ML_KEM_768_CIPHERTEXT_BYTES,
      ),
    };
  }

  if (!Array.isArray(obj.keys)) {
    throw new TypeError("private_info.payload.keys must be an array");
  }
  if (obj.keys.length === 0 || obj.keys.length > MAX_MUID_ENVELOPE_RECIPIENTS) {
    throw new TypeError(
      "private_info.payload.keys must contain between 1 and " +
        MAX_MUID_ENVELOPE_RECIPIENTS +
        " recipients",
    );
  }

  const keys = obj.keys.map((entry, index) => {
    const item = asRecord(entry, "private_info.payload.keys[" + index + "]");
    assertOnlyKeys(item, "private_info.payload.keys[" + index + "]", [
      "fingerprint",
      "mlKemCipherText",
      "encryptedAesKey",
    ]);
    return {
      fingerprint: base64FromCBOR(
        item.fingerprint,
        "private_info.payload.keys[" + index + "].fingerprint",
        MUID_FINGERPRINT_BYTES,
      ),
      mlKemCipherText: base64FromCBOR(
        item.mlKemCipherText,
        "private_info.payload.keys[" + index + "].mlKemCipherText",
        MUID_ML_KEM_768_CIPHERTEXT_BYTES,
      ),
      encryptedAesKey: base64FromCBOR(
        item.encryptedAesKey,
        "private_info.payload.keys[" + index + "].encryptedAesKey",
        MUID_ENCRYPTED_AES_KEY_BYTES,
      ),
    };
  });
  if (new Set(keys.map((key) => key.fingerprint)).size !== keys.length) {
    throw new TypeError("Duplicate private-info envelope recipient");
  }
  return { iv, ciphertext, keys };
}

/**
 * Convert an encrypted MajikEnvelope v3 value into its CBOR-native representation. Plaintext is never included in the returned representation.
 *
 * @param input - Encrypted envelope JSON.
 * @returns CBOR-native envelope with raw byte strings.
 */
export function envelopeToCBOR(
  envelope: MUIDPrivateInfoJSON | MajikEnvelopeV3JSON,
): MUIDEnvelopeCBOR {
  const envelopeRecord = asRecord(envelope, "private_info");
  assertOnlyKeys(envelopeRecord, "private_info", [
    "version",
    "fingerprint",
    "payload",
    "plaintext",
  ]);
  if (
    envelopeRecord.plaintext !== undefined &&
    typeof envelopeRecord.plaintext !== "string"
  ) {
    throw new TypeError("private_info.plaintext must be a string when present");
  }
  if (envelopeRecord.version !== 3) {
    throw new TypeError("private_info.version must be MajikEnvelope v3");
  }

  return {
    version: 3,
    fingerprint: bytesFromBase64(
      envelopeRecord.fingerprint,
      "private_info.fingerprint",
      MUID_FINGERPRINT_BYTES,
    ),
    payload: envelopePayloadToCBOR(
      envelopeRecord.payload as MajikEnvelopeV3JSON["payload"],
    ),
  };
}

/**
 * Validate and convert a CBOR-native MajikEnvelope v3 value into JSON-compatible encrypted envelope data.
 *
 * @param input - Decoded CBOR value.
 * @returns Encrypted envelope JSON without plaintext.
 */
export function envelopeFromCBOR(input: unknown): MUIDPrivateInfoJSON {
  const obj = asRecord(input, "private_info");
  assertOnlyKeys(obj, "private_info", ["version", "fingerprint", "payload"]);
  if (obj.version !== 3) {
    throw new TypeError("private_info.version must be MajikEnvelope v3");
  }

  const result: MUIDPrivateInfoJSON = {
    version: 3,
    fingerprint: base64FromCBOR(
      obj.fingerprint,
      "private_info.fingerprint",
      MUID_FINGERPRINT_BYTES,
    ),
    payload: envelopePayloadFromCBOR(obj.payload),
  };

  // This round-trip also ensures the reverse path obeys the writer's limits.
  envelopeToCBOR(result);
  return result;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index++) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

/** Convert versioned private-info JSON into its CBOR-native representation. */
function privateInfoToCBOR(
  input: MUIDPrivateInfoEnvelopeJSON,
  signingKey: MUIDSigningKeyJSON,
): MUIDPrivateInfoCBOR {
  if ("format" in input) {
    const record = asRecord(input, "private_info");
    assertOnlyKeys(record, "private_info", ["format", "bytes"]);
    if (record.format !== "mjkmsg-v1") {
      throw new TypeError("private_info.format must be mjkmsg-v1");
    }
    const bytes = bytesFromBase64(
      record.bytes,
      "private_info.bytes",
      undefined,
      undefined,
      MAX_MUID_PAYLOAD_BYTES,
    );
    const envelope = MajikEnvelope.fromMJKMSG(bytes);
    const x25519 = signingKey.keys.find((entry) => entry.id === KeyId.X25519);
    const kem = signingKey.keys.find((entry) => entry.id === envelope.kemKeyId);
    if (!x25519 || !kem) {
      throw new TypeError("MJKMSG V1 private_info requires registered X25519 and KEM keys");
    }
    const x25519Bytes = bytesFromBase64(
      x25519.publicKey,
      "signing_key.keys[classic:x25519].publicKey",
      MUID_X25519_PUBLIC_KEY_BYTES,
    );
    const kemPublicKey = bytesFromBase64(
      kem.publicKey,
      "signing_key.keys[selectedKem].publicKey",
    );
    const kemFingerprint = computeMJKMSGV1KemPublicKeyFingerprint({
      publicKey: kemPublicKey,
      keyId: envelope.kemKeyId,
      suiteId: envelope.suiteId,
    });
    const addressedToIdentity = envelope.data.recipients.some((recipient) =>
      recipient.identityFingerprint === signingKey.fingerprint &&
      recipient.identityPublicKey === x25519.publicKey &&
      equalBytes(recipient.keyAgreementPublicKey, x25519Bytes) &&
      equalBytes(recipient.kemKeyFingerprint, kemFingerprint),
    );
    if (!addressedToIdentity) {
      throw new TypeError("MJKMSG V1 private_info recipient does not match signing_key");
    }
    return { format: "mjkmsg-v1", bytes };
  }

  const envelope = envelopeToCBOR(input as MUIDPrivateInfoJSON);
  if ((input as MUIDPrivateInfoJSON).fingerprint !== signingKey.fingerprint) {
    throw new TypeError("private_info.fingerprint must match signing_key.fingerprint");
  }
  return envelope;
}

/** Convert CBOR private-info into its version-aware JSON wrapper. */
function privateInfoFromCBOR(input: unknown): MUIDPrivateInfoEnvelopeJSON {
  const record = asRecord(input, "private_info");
  if (record.format === "mjkmsg-v1") {
    assertOnlyKeys(record, "private_info", ["format", "bytes"]);
    if (
      !(record.bytes instanceof Uint8Array) ||
      record.bytes.byteLength === 0 ||
      record.bytes.byteLength > MAX_MUID_PAYLOAD_BYTES
    ) {
      throw new TypeError("MJKMSG V1 private_info.bytes must be a bounded non-empty CBOR byte string");
    }
    const bytes = Uint8Array.from(record.bytes);
    MajikEnvelope.fromMJKMSG(bytes);
    return {
      format: "mjkmsg-v1",
      bytes: bytesToBase64(bytes),
    } satisfies MJKMSGV1PrivateInfoJSON;
  }
  return envelopeFromCBOR(input);
}

// ─── Complete document ──────────────────────────────────────────────────────

/**
 * Validate and convert a logical MUID JSON document into its CBOR-native root payload.
 *
 * @param input - Logical MUID document.
 * @returns CBOR-native MUID payload.
 */
export function muidDocumentToCBOR(
  document: MajikUniversalIDMUIDCanonicalJSON,
): MajikUniversalIDMUIDCBOR {
  const documentRecord = asRecord(document, "MUID payload");
  assertOnlyKeys(documentRecord, "MUID payload", [
    "version",
    "id",
    "signing_key",
    "signature",
    "private_info",
  ]);
  requiredVersionOne(documentRecord.version, "MUID payload version");
  const id = requiredSafeText(
    documentRecord.id,
    "id",
    MAX_MUID_IDENTITY_FIELD_CHARS,
  );
  const signing_key = signingKeyToCBOR(
    documentRecord.signing_key as MUIDSigningKeyJSON,
  );
  const signature = compactSignatureToCBOR(
    documentRecord.signature as MUIDCompactSignatureJSON,
  );

  const signatureRecord = documentRecord.signature as unknown as Record<
    string,
    unknown
  >;
  const signingKeyRecord = documentRecord.signing_key as unknown as Record<
    string,
    unknown
  >;
  if (signatureRecord.signerId !== signingKeyRecord.fingerprint) {
    throw new TypeError(
      "signature.signerId must match signing_key.fingerprint",
    );
  }

  let private_info: MUIDPrivateInfoCBOR | undefined;
  if (documentRecord.private_info !== undefined) {
    private_info = privateInfoToCBOR(
      documentRecord.private_info as MUIDPrivateInfoEnvelopeJSON,
      documentRecord.signing_key as MUIDSigningKeyJSON,
    );
  }

  return {
    version: MUID_PAYLOAD_VERSION,
    id,
    signing_key,
    signature,
    ...(private_info !== undefined ? { private_info } : {}),
  };
}

/**
 * Validate and convert a decoded CBOR root payload into a logical MUID JSON document.
 *
 * @param input - Decoded CBOR payload.
 * @returns Logical MUID JSON document.
 */
export function muidDocumentFromCBOR(
  input: unknown,
): MajikUniversalIDMUIDCanonicalJSON {
  const obj = asRecord(input, "MUID payload");
  assertOnlyKeys(obj, "MUID payload", [
    "version",
    "id",
    "signing_key",
    "signature",
    "private_info",
  ]);
  requiredVersionOne(obj.version, "MUID payload version");

  const result: MajikUniversalIDMUIDCanonicalJSON = {
    version: 1,
    id: requiredString(obj.id, "id", 256),
    signing_key: signingKeyFromCBOR(obj.signing_key),
    signature: compactSignatureFromCBOR(obj.signature),
    ...(obj.private_info !== undefined
      ? { private_info: privateInfoFromCBOR(obj.private_info) }
      : {}),
  };

  // Cross-field invariants are checked on all decoded, untrusted documents.
  muidDocumentToCBOR(result);
  return result;
}
