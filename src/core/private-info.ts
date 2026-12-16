/**
 * MUID private-info compatibility adapter.
 *
 * New writes use MJKMSG V1. Historical MajikEnvelope V3 values remain readable
 * without changing their serialized representation or V1 wire contract.
 */
import { KeyId, type MajikKey } from "@majikah/majik-key";
import {
  computeMJKMSGV1KemPublicKeyFingerprint,
  getMJKMSGV1SuiteForKem,
} from "@majikah/majik-envelope";
import {
  MajikEnvelope,
  MajikEnvelopeV3,
  type MJKMSGV1RecipientPrivateKey,
  type MJKMSGV1RecipientPublicKey,
  type MajikEnvelopeV3JSON,
} from "@majikah/majik-envelope";
import type {
  MJKMSGV1PrivateInfoJSON,
  MUIDPrivateInfoEnvelopeJSON,
  PrivatePersonalInfo,
} from "./schema.js";

const MAX_MJKMSG_PRIVATE_INFO_BYTES = 128 * 1024 * 1024;

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.byteLength; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, Math.min(bytes.byteLength, offset + 0x8000)));
  }
  return btoa(binary);
}

function decodeCanonicalBase64(value: string): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length > Math.ceil(MAX_MJKMSG_PRIVATE_INFO_BYTES / 3) * 4 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    throw new TypeError("MJKMSG V1 private-info bytes must be canonical padded Base64");
  }
  let binary: string;
  try { binary = atob(value); } catch (error) {
    throw new TypeError("MJKMSG V1 private-info bytes are not valid Base64", { cause: error });
  }
  if (binary.length === 0 || binary.length > MAX_MJKMSG_PRIVATE_INFO_BYTES) {
    throw new TypeError("MJKMSG V1 private-info bytes are empty or exceed the supported size");
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  if (encodeBase64(bytes) !== value) {
    bytes.fill(0);
    throw new TypeError("MJKMSG V1 private-info bytes are not canonical Base64");
  }
  return bytes;
}

export function isMJKMSGV1PrivateInfo(
  value: unknown,
): value is MJKMSGV1PrivateInfoJSON {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  return record.format === "mjkmsg-v1" && typeof record.bytes === "string";
}

export function parseMJKMSGV1PrivateInfo(value: MJKMSGV1PrivateInfoJSON): MajikEnvelope {
  const fields = Object.keys(value as unknown as Record<string, unknown>);
  if (fields.length !== 2 || !fields.includes("format") || !fields.includes("bytes")) {
    throw new TypeError("MJKMSG V1 private-info wrapper contains unsupported fields");
  }
  const bytes = decodeCanonicalBase64(value.bytes);
  try {
    return MajikEnvelope.fromMJKMSG(bytes);
  } finally {
    bytes.fill(0);
  }
}

function privateInfoRecipient(key: MajikKey, kemKeyId: KeyId): MJKMSGV1RecipientPublicKey {
  if (!key.hasKeys([kemKeyId, KeyId.X25519])) {
    throw new TypeError("MajikKey must contain the selected KEM and X25519 public keys");
  }
  return {
    identityFingerprint: key.fingerprint,
    identityPublicKey: key.publicKeyBase64,
    kemPublicKey: key.getPublicKey(kemKeyId),
    keyAgreementPublicKey: key.getPublicKey(KeyId.X25519),
  };
}

export async function encryptPrivateInfoV1(
  info: PrivatePersonalInfo,
  key: MajikKey,
  kemKeyId: KeyId = KeyId.ML_KEM_768,
): Promise<MJKMSGV1PrivateInfoJSON> {
  if (key.isLocked) throw new TypeError("MajikKey must be unlocked to encrypt private information");
  const envelope = await MajikEnvelope.encrypt({
    recipients: [privateInfoRecipient(key, kemKeyId)],
    plaintext: new TextEncoder().encode(JSON.stringify(info)),
    kemKeyId,
    contentType: "application/json",
    contentEncoding: "utf-8",
  });
  return Object.freeze({ format: "mjkmsg-v1", bytes: encodeBase64(envelope.toMJKMSG()) });
}

async function decryptMJKMSGV1(envelope: MajikEnvelope, key: MajikKey): Promise<Uint8Array> {
  const kemKeyId = envelope.kemKeyId;
  const expected = privateInfoRecipient(key, kemKeyId);
  const suiteId = getMJKMSGV1SuiteForKem(kemKeyId).id;
  const expectedKemFingerprint = computeMJKMSGV1KemPublicKeyFingerprint({
    publicKey: expected.kemPublicKey,
    keyId: kemKeyId,
    suiteId,
  });
  const recipient = envelope.data.recipients.find((entry) =>
    entry.identityFingerprint === expected.identityFingerprint &&
    entry.identityPublicKey === expected.identityPublicKey &&
    entry.kemKeyFingerprint.every((byte, index) => byte === expectedKemFingerprint[index]) &&
    entry.keyAgreementPublicKey.every((byte, index) => byte === expected.keyAgreementPublicKey[index]),
  );
  if (!recipient) throw new TypeError("The MJKMSG V1 private-info envelope is not addressed to this MajikKey");
  const privateRecipient: MJKMSGV1RecipientPrivateKey = {
    ...expected,
    kemSecretKey: key.getPrivateKey(kemKeyId),
    keyAgreementSecretKey: key.getPrivateKey(KeyId.X25519),
  };
  return envelope.decrypt(privateRecipient);
}

export async function decryptPrivateInfo(
  value: MUIDPrivateInfoEnvelopeJSON,
  key: MajikKey,
): Promise<PrivatePersonalInfo> {
  if (isMJKMSGV1PrivateInfo(value)) {
    const plaintext = await decryptMJKMSGV1(parseMJKMSGV1PrivateInfo(value), key);
    try {
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)) as PrivatePersonalInfo;
    } finally {
      plaintext.fill(0);
    }
  }
  const legacy = MajikEnvelopeV3.fromJSON(value as MajikEnvelopeV3JSON);
  const plaintext = await legacy.decrypt({
    fingerprint: key.fingerprint,
    mlKemSecretKey: key.getPrivateKey(KeyId.ML_KEM_768),
  });
  return JSON.parse(plaintext) as PrivatePersonalInfo;
}

export async function sharePrivateInfoV1(
  info: PrivatePersonalInfo,
  senderKey: MajikKey,
  recipients: readonly MajikKey[],
  requestedKemKeyId?: KeyId,
  currentEnvelope?: MUIDPrivateInfoEnvelopeJSON,
): Promise<string> {
  let kemKeyId = requestedKemKeyId;
  if (!kemKeyId && isMJKMSGV1PrivateInfo(currentEnvelope)) {
    kemKeyId = parseMJKMSGV1PrivateInfo(currentEnvelope).kemKeyId;
  }
  kemKeyId ??= KeyId.ML_KEM_768;
  const unique = new Map<string, MajikKey>();
  unique.set(senderKey.fingerprint, senderKey);
  for (const recipient of recipients) {
    const existing = unique.get(recipient.fingerprint);
    if (existing) {
      const existingKemKey = existing.getPublicKey(kemKeyId);
      const recipientKemKey = recipient.getPublicKey(kemKeyId);
      if (
        existing.publicKeyBase64 !== recipient.publicKeyBase64 ||
        existingKemKey.byteLength !== recipientKemKey.byteLength ||
        !existingKemKey.every((byte, index) => byte === recipientKemKey[index])
      ) {
        throw new TypeError("Duplicate MJKMSG recipient fingerprint resolves to different key material");
      }
    }
    unique.set(recipient.fingerprint, recipient);
  }
  const envelope = await MajikEnvelope.encrypt({
    recipients: [...unique.values()].map((key) => privateInfoRecipient(key, kemKeyId!)),
    plaintext: new TextEncoder().encode(JSON.stringify(info)),
    kemKeyId,
    contentType: "application/json",
    contentEncoding: "utf-8",
  });
  return envelope.toMJKMSGString();
}
