/**
 * Conversion between MUID's logical JSON representation and CBOR-native
 * structures. Structural validation is separate from cryptographic trust.
 */
import type { MajikEnvelopeJSON } from "@majikah/majik-envelope";
import {
  MAX_MUID_CIPHERTEXT_BYTES,
  MAX_MUID_ENVELOPE_RECIPIENTS,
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
  MUID_X25519_PUBLIC_KEY_BYTES,
} from "./constants.js";
import type {
  MajikUniversalIDMUIDCBOR,
  MajikUniversalIDMUIDDocumentJSON,
  MUIDCompactSignatureCBOR,
  MUIDCompactSignatureJSON,
  MUIDEnvelopeCBOR,
  MUIDEnvelopeGroupPayloadCBOR,
  MUIDEnvelopePayloadCBOR,
  MUIDEnvelopeSinglePayloadCBOR,
  MUIDPrivateInfoJSON,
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

function optionalString(
  value: unknown,
  path: string,
  maxLength = 4096,
): string | undefined {
  if (value === undefined) return undefined;
  return requiredString(value, path, maxLength);
}

function requiredVersionOne(value: unknown, path: string): void {
  if (value !== 1) throw new TypeError(path + " must be version 1");
}

function requiredPositiveInteger(value: unknown, path: string): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 1
  ) {
    throw new TypeError(path + " must be a positive safe integer");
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
      path + " must be " + expectedLength + " bytes; received " + value.byteLength,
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

function publicKeyEntryToCBOR(
  entry: MUIDPublicKeyEntryJSON,
): MUIDPublicKeyEntryCBOR {
  const id = requiredString(
    entry.id,
    "signing_key.keys[].id",
    MAX_MUID_KEY_ID_CHARS,
  );

  if (!/^[a-z0-9][a-z0-9._-]*:[a-z0-9][a-z0-9._-]*$/.test(id)) {
    throw new TypeError(
      "signing_key.keys[].id must use the namespaced family:name format",
    );
  }

  const publicKey = bytesFromBase64(
    entry.publicKey,
    "signing_key.keys[].publicKey",
    KNOWN_PUBLIC_KEY_LENGTHS[id],
    undefined,
    MAX_MUID_PUBLIC_KEY_BYTES,
  );
  return { id, publicKey };
}

export function signingKeyToCBOR(
  signingKey: MUIDSigningKeyJSON,
): MUIDSigningKeyCBOR {
  requiredVersionOne(signingKey.version, "signing_key.version");

  const fingerprint = bytesFromBase64(
    signingKey.fingerprint,
    "signing_key.fingerprint",
    MUID_FINGERPRINT_BYTES,
  );
  const keysVersion = requiredPositiveInteger(
    signingKey.keysVersion,
    "signing_key.keysVersion",
  );

  if (
    !Array.isArray(signingKey.keys) ||
    signingKey.keys.length === 0 ||
    signingKey.keys.length > MAX_MUID_KEYS
  ) {
    throw new TypeError(
      "signing_key.keys must contain between 1 and " + MAX_MUID_KEYS + " entries",
    );
  }

  const keys = signingKey.keys.map(publicKeyEntryToCBOR);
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

  // Key entry order is semantic-free and normalized for reproducible output.
  keys.sort((a, b) => compareText(a.id, b.id));
  return { version: 1, fingerprint, keysVersion, keys };
}

export function signingKeyFromCBOR(input: unknown): MUIDSigningKeyJSON {
  const obj = asRecord(input, "signing_key");
  assertOnlyKeys(obj, "signing_key", ["version", "fingerprint", "keysVersion", "keys"]);
  requiredVersionOne(obj.version, "signing_key.version");
  if (!Array.isArray(obj.keys)) {
    throw new TypeError("signing_key.keys must be an array");
  }

  const keys = obj.keys.map((item, index) => {
    const entry = asRecord(item, "signing_key.keys[" + index + "]");
    assertOnlyKeys(entry, "signing_key.keys[" + index + "]", ["id", "publicKey"]);
    return {
      id: requiredString(
        entry.id,
        "signing_key.keys[" + index + "].id",
        MAX_MUID_KEY_ID_CHARS,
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

export function compactSignatureToCBOR(
  signature: MUIDCompactSignatureJSON,
): MUIDCompactSignatureCBOR {
  requiredVersionOne(signature.v, "signature.v");

  return {
    v: 1,
    signerId: bytesFromBase64(
      signature.signerId,
      "signature.signerId",
      MUID_FINGERPRINT_BYTES,
    ),
    contentHash: bytesFromBase64(
      signature.contentHash,
      "signature.contentHash",
      MUID_SHA256_BYTES,
    ),
    ...(signature.contentType !== undefined
      ? {
          contentType: requiredString(
            signature.contentType,
            "signature.contentType",
            1024,
          ),
        }
      : {}),
    timestamp: requiredString(signature.timestamp, "signature.timestamp", 64),
    edSignature: bytesFromBase64(
      signature.edSignature,
      "signature.edSignature",
      MUID_ED25519_SIGNATURE_BYTES,
    ),
    mlDsaSignature: bytesFromBase64(
      signature.mlDsaSignature,
      "signature.mlDsaSignature",
      MUID_ML_DSA_87_SIGNATURE_BYTES,
    ),
    ...(signature.allowlistHash !== undefined
      ? {
          allowlistHash: bytesFromBase64(
            signature.allowlistHash,
            "signature.allowlistHash",
            MUID_SHA256_BYTES,
          ),
        }
      : {}),
    ...(signature.validUntil !== undefined
      ? {
          validUntil: requiredString(
            signature.validUntil,
            "signature.validUntil",
            64,
          ),
        }
      : {}),
    ...(signature.versionChainHash !== undefined
      ? {
          versionChainHash: bytesFromBase64(
            signature.versionChainHash,
            "signature.versionChainHash",
            MUID_SHA256_BYTES,
          ),
        }
      : {}),
    ...(signature.sessionContextHash !== undefined
      ? {
          sessionContextHash: bytesFromBase64(
            signature.sessionContextHash,
            "signature.sessionContextHash",
            MUID_SHA256_BYTES,
          ),
        }
      : {}),
  };
}

export function compactSignatureFromCBOR(
  input: unknown,
): MUIDCompactSignatureJSON {
  const obj = asRecord(input, "signature");
  assertOnlyKeys(obj, "signature", [
    "v", "signerId", "contentHash", "contentType", "timestamp",
    "edSignature", "mlDsaSignature", "allowlistHash", "validUntil",
    "versionChainHash", "sessionContextHash",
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
    timestamp: requiredString(obj.timestamp, "signature.timestamp", 64),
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

  const contentType = optionalString(obj.contentType, "signature.contentType", 1024);
  const validUntil = optionalString(obj.validUntil, "signature.validUntil", 64);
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
  input: MajikEnvelopeJSON["payload"],
): MUIDEnvelopePayloadCBOR {
  const payload = input as unknown as Record<string, unknown>;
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

  const entries = payload.keys as unknown[];
  if (
    entries.length === 0 ||
    entries.length > MAX_MUID_ENVELOPE_RECIPIENTS
  ) {
    throw new TypeError(
      "private_info.payload.keys must contain between 1 and " +
        MAX_MUID_ENVELOPE_RECIPIENTS +
        " recipients",
    );
  }

  const keys = entries.map((entry, index) => {
    const item = asRecord(entry, "private_info.payload.keys[" + index + "]");
    assertOnlyKeys(item, "private_info.payload.keys[" + index + "]", [
      "fingerprint", "mlKemCipherText", "encryptedAesKey",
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

function envelopePayloadFromCBOR(
  input: unknown,
): MajikEnvelopeJSON["payload"] {
  const obj = asRecord(input, "private_info.payload");
  const hasSingle = obj.mlKemCipherText !== undefined;
  const hasGroup = obj.keys !== undefined;
  if (hasSingle) {
    assertOnlyKeys(obj, "private_info.payload", ["iv", "ciphertext", "mlKemCipherText"]);
  } else if (hasGroup) {
    assertOnlyKeys(obj, "private_info.payload", ["iv", "ciphertext", "keys"]);
  }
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
  if (
    obj.keys.length === 0 ||
    obj.keys.length > MAX_MUID_ENVELOPE_RECIPIENTS
  ) {
    throw new TypeError(
      "private_info.payload.keys must contain between 1 and " +
        MAX_MUID_ENVELOPE_RECIPIENTS +
        " recipients",
    );
  }

  const keys = obj.keys.map((entry, index) => {
    const item = asRecord(entry, "private_info.payload.keys[" + index + "]");
    assertOnlyKeys(item, "private_info.payload.keys[" + index + "]", [
      "fingerprint", "mlKemCipherText", "encryptedAesKey",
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

export function envelopeToCBOR(
  envelope: MUIDPrivateInfoJSON | MajikEnvelopeJSON,
): MUIDEnvelopeCBOR {
  if (envelope.version !== 3) {
    throw new TypeError("private_info.version must be MajikEnvelope v3");
  }

  return {
    version: 3,
    fingerprint: bytesFromBase64(
      envelope.fingerprint,
      "private_info.fingerprint",
      MUID_FINGERPRINT_BYTES,
    ),
    payload: envelopePayloadToCBOR(envelope.payload),
  };
}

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

// ─── Complete document ──────────────────────────────────────────────────────

export function muidDocumentToCBOR(
  document: MajikUniversalIDMUIDDocumentJSON,
): MajikUniversalIDMUIDCBOR {
  requiredVersionOne(document.version, "MUID payload version");
  const id = requiredString(document.id, "id", 256);
  const signing_key = signingKeyToCBOR(document.signing_key);
  const signature = compactSignatureToCBOR(document.signature);

  if (document.signature.signerId !== document.signing_key.fingerprint) {
    throw new TypeError("signature.signerId must match signing_key.fingerprint");
  }

  let private_info: MUIDEnvelopeCBOR | undefined;
  if (document.private_info !== undefined) {
    private_info = envelopeToCBOR(document.private_info);
    if (document.private_info.fingerprint !== document.signing_key.fingerprint) {
      throw new TypeError(
        "private_info.fingerprint must match signing_key.fingerprint",
      );
    }
  }

  return {
    version: MUID_PAYLOAD_VERSION,
    id,
    signing_key,
    signature,
    ...(private_info !== undefined ? { private_info } : {}),
  };
}

export function muidDocumentFromCBOR(
  input: unknown,
): MajikUniversalIDMUIDDocumentJSON {
  const obj = asRecord(input, "MUID payload");
  assertOnlyKeys(obj, "MUID payload", [
    "version", "id", "signing_key", "signature", "private_info",
  ]);
  requiredVersionOne(obj.version, "MUID payload version");

  const result: MajikUniversalIDMUIDDocumentJSON = {
    version: 1,
    id: requiredString(obj.id, "id", 256),
    signing_key: signingKeyFromCBOR(obj.signing_key),
    signature: compactSignatureFromCBOR(obj.signature),
    ...(obj.private_info !== undefined
      ? { private_info: envelopeFromCBOR(obj.private_info) }
      : {}),
  };

  // Cross-field invariants are checked on all decoded, untrusted documents.
  muidDocumentToCBOR(result);
  return result;
}
