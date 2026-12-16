/**
 * Strict JSON/CBOR adapters and canonical identity transcript for MUID V2.
 *
 * The V2 identity attestation is a complete Majik Signature V2 record. Its
 * contentHash must equal the selected MajikHash digest of the canonical
 * transcript assembled here. The signature's embedded key subset must match
 * the MUID public-key registry.
 *
 * Private information is versioned independently from the MUID domain
 * protocol: historical V3 envelopes remain readable and new artifacts carry
 * exact MJKMSG V1 bytes as a native CBOR byte string.
 */
import { KeyId } from "@majikah/majik-key";
import { sha256 } from "@noble/hashes/sha2.js";
import { MajikEnvelope } from "@majikah/majik-envelope";
import {
  MajikHash,
  MajikSignatureRecordV2,
} from "@majikah/majik-signature";
import {
  computeMJKMSGV1KemPublicKeyFingerprint,
} from "@majikah/majik-envelope";
import {
  MAX_MUID_V2_ID_CHARS,
  MAX_MUID_V2_KEY_ID_CHARS,
  MAX_MUID_V2_KEYS,
  MAX_MUID_V2_PAYLOAD_BYTES,
  MAX_MUID_V2_PUBLIC_KEY_BYTES,
  MAX_MUID_V2_SIGNATURE_BYTES,
  MUID_V2_FINGERPRINT_BYTES,
  MUID_V2_PAYLOAD_VERSION,
  MUID_V2_X25519_PUBLIC_KEY_BYTES,
} from "./constants.js";
import {
  MAX_MUID_CBOR_DEPTH,
  MAX_MUID_CBOR_ITEMS,
} from "../v1/muid/constants.js";
import type {
  MajikUniversalIDMUIDV2CBOR,
  MajikUniversalIDMUIDV2JSON,
  MUIDV2IdentityInput,
  MUIDV2PublicKeyEntryCBOR,
  MUIDV2PublicKeyEntryJSON,
  MUIDV2SigningKeyCBOR,
  MUIDV2SigningKeyJSON,
  MUIDV2PrivateInfoCBOR,
  MJKMSGV1PrivateInfoCBOR,
} from "./types.js";
import {
  envelopeFromCBOR,
  envelopeToCBOR,
} from "../v1/muid/cbor-wire.js";
import { decodeMUIDCBOR, encodeMUIDCBOR } from "../v1/muid/cbor.js";
import type { MUIDPrivateInfoJSON } from "../v1/muid/types.js";
import type { MUIDPrivateInfoEnvelopeJSON, MJKMSGV1PrivateInfoJSON } from "../../core/schema.js";

const REGISTERED_KEY_IDS = new Set<string>(Object.values(KeyId));
const UTF8 = new TextEncoder();
const TRANSCRIPT_DOMAIN = UTF8.encode("majik-universal-id-identity-v2\0");

/**
 * Inspect untrusted JSON/CBOR-derived object graphs without invoking getters.
 * V2 document APIs accept plain data only: dense standard arrays, plain maps,
 * bounded strings/bytes, finite numbers and primitive values.
 */
function assertSafeInputGraph(input: unknown, path: string): void {
  type Frame = { value: unknown; depth: number; exit?: boolean };
  const stack: Frame[] = [{ value: input, depth: 0 }];
  const active = new WeakSet<object>();
  let nodes = 0;
  let bytes = 0;

  const addBytes = (length: number): void => {
    bytes += length;
    if (bytes > MAX_MUID_V2_PAYLOAD_BYTES) {
      throw new TypeError(path + " exceeds the maximum supported input size");
    }
  };

  while (stack.length > 0) {
    const frame = stack.pop()!;
    const value = frame.value;
    if (frame.exit) {
      active.delete(value as object);
      continue;
    }

    nodes++;
    if (nodes > MAX_MUID_CBOR_ITEMS) {
      throw new TypeError(path + " exceeds the maximum item count");
    }
    if (frame.depth > MAX_MUID_CBOR_DEPTH) {
      throw new TypeError(path + " exceeds the maximum nesting depth");
    }

    if (value === null || value === undefined || typeof value === "boolean") {
      // Optional JSON fields may be explicitly undefined in caller-built
      // objects. Required fields are still rejected by their schema validators.
      addBytes(1);
      continue;
    }
    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        throw new TypeError(path + " contains a non-finite number");
      }
      addBytes(8);
      continue;
    }
    if (typeof value === "string") {
      if (value.length > MAX_MUID_V2_PAYLOAD_BYTES) {
        throw new TypeError(path + " exceeds the maximum supported input size");
      }
      addBytes(UTF8.encode(value).byteLength);
      continue;
    }
    if (value instanceof Uint8Array) {
      addBytes(value.byteLength);
      continue;
    }
    if (value instanceof ArrayBuffer) {
      addBytes(value.byteLength);
      continue;
    }
    if (typeof value !== "object") {
      throw new TypeError(path + " contains an unsupported value");
    }

    const objectValue = value as object;
    if (active.has(objectValue)) {
      throw new TypeError(path + " contains a cyclic object reference");
    }
    active.add(objectValue);
    stack.push({ value, depth: frame.depth, exit: true });

    if (Array.isArray(value)) {
      if (
        Object.getPrototypeOf(value) !== Array.prototype ||
        value.length > MAX_MUID_CBOR_ITEMS
      ) {
        throw new TypeError(path + " arrays must be bounded standard arrays");
      }
      const keys = Reflect.ownKeys(value);
      if (
        keys.some((key) => typeof key !== "string") ||
        keys.length !== value.length + 1
      ) {
        throw new TypeError(path + " arrays must not contain symbols or extra properties");
      }
      for (let index = 0; index < value.length; index++) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
          throw new TypeError(path + " arrays must be dense enumerable data properties");
        }
        stack.push({ value: descriptor.value, depth: frame.depth + 1 });
      }
      continue;
    }

    const prototype = Object.getPrototypeOf(objectValue);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError(path + " maps must be plain objects");
    }
    const keys = Reflect.ownKeys(objectValue);
    if (keys.some((key) => typeof key !== "string")) {
      throw new TypeError(path + " maps must not contain symbol keys");
    }
    for (const key of keys as string[]) {
      if (key === "__proto__" || key === "prototype") {
        throw new TypeError(path + " maps contain a forbidden property name");
      }
      if (key.length > MAX_MUID_V2_PAYLOAD_BYTES) {
        throw new TypeError(path + " contains an oversized property name");
      }
      addBytes(UTF8.encode(key).byteLength);
      const descriptor = Object.getOwnPropertyDescriptor(objectValue, key);
      if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
        throw new TypeError(path + "." + key + " must be an enumerable data property");
      }
      stack.push({ value: descriptor.value, depth: frame.depth + 1 });
    }
  }
}

function asRecord(value: unknown, path: string): Record<string, unknown> {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    value instanceof Uint8Array ||
    value instanceof ArrayBuffer
  ) {
    throw new TypeError(path + " must be a plain object");
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(path + " must be a plain object");
  }
  const keys = Reflect.ownKeys(value);
  if (keys.some((key) => typeof key !== "string")) {
    throw new TypeError(path + " must not contain symbol keys");
  }
  for (const key of keys as string[]) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
      throw new TypeError(path + "." + key + " must be an enumerable data property");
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

function requiredText(value: unknown, path: string, maxLength: number): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLength ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new TypeError(path + " must be a non-empty bounded string without control characters");
  }
  return value;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bytesFromBase64(
  value: unknown,
  path: string,
  expectedLength?: number,
): Uint8Array {
  if (
    typeof value === "string" &&
    value.length > Math.ceil((MAX_MUID_V2_PUBLIC_KEY_BYTES * 4) / 3) + 4
  ) {
    throw new TypeError(path + " exceeds the maximum encoded public-key size");
  }
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    throw new TypeError(path + " must be canonical padded Base64");
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch (error) {
    throw new TypeError(path + " is not valid Base64", { cause: error });
  }
  const output = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) output[i] = binary.charCodeAt(i);
  if (bytesToBase64(output) !== value) {
    throw new TypeError(path + " must be canonical padded Base64");
  }
  if (expectedLength !== undefined && output.byteLength !== expectedLength) {
    throw new TypeError(path + " must contain exactly " + expectedLength + " bytes");
  }
  if (output.byteLength > MAX_MUID_V2_PUBLIC_KEY_BYTES) {
    throw new TypeError(path + " exceeds the maximum public-key size");
  }
  return output;
}

function requiredTimestamp(value: unknown, path: string): string {
  const timestamp = requiredText(value, path, 64);
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/.exec(timestamp);
  if (!match) {
    throw new TypeError(path + " must be a valid ISO 8601 timestamp");
  }

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const daysInMonth = [
    31, leapYear ? 29 : 28, 31, 30, 31, 30,
    31, 31, 30, 31, 30, 31,
  ];

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonth[month - 1] ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    throw new TypeError(path + " must be a valid ISO 8601 timestamp");
  }
  if (match[9] !== undefined) {
    const offsetHours = Number(match[10]);
    const offsetMinutes = Number(match[11]);
    if (offsetHours > 23 || offsetMinutes > 59) {
      throw new TypeError(path + " must be a valid ISO 8601 timestamp");
    }
  }
  if (Number.isNaN(Date.parse(timestamp))) {
    throw new TypeError(path + " must be a valid ISO 8601 timestamp");
  }
  return timestamp;
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const length = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.byteLength - b.byteLength;
}

function appendLengthPrefixed(target: Uint8Array[], value: Uint8Array): void {
  if (value.byteLength > 0xffffffff) {
    throw new TypeError("MUID V2 transcript field exceeds the uint32 length limit");
  }
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, value.byteLength, false);
  target.push(length, value);
}

function appendUint32(target: Uint8Array[], value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) {
    throw new TypeError("MUID V2 transcript integer must be an unsigned uint32");
  }
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  target.push(bytes);
}

function concatenate(chunks: readonly Uint8Array[]): Uint8Array {
  const size = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
  const output = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function requiredKeyId(value: unknown, path: string): import("@majikah/majik-key").KeyId {
  const id = requiredText(value, path, MAX_MUID_V2_KEY_ID_CHARS);
  if (!REGISTERED_KEY_IDS.has(id)) {
    throw new TypeError(path + " must be a registered Majik Key KeyId");
  }
  return id as import("@majikah/majik-key").KeyId;
}

function publicKeyEntryToCBOR(
  input: MUIDV2PublicKeyEntryJSON,
  index: number,
): MUIDV2PublicKeyEntryCBOR {
  const entry = asRecord(input, "signingKey.keys[" + index + "]");
  assertOnlyKeys(entry, "signingKey.keys[" + index + "]", ["id", "publicKey"]);
  const id = requiredKeyId(entry.id, "signingKey.keys[" + index + "].id");
  const publicKey = bytesFromBase64(
    entry.publicKey,
    "signingKey.keys[" + index + "].publicKey",
  );
  if (publicKey.byteLength === 0) {
    throw new TypeError("signingKey.keys[" + index + "].publicKey must not be empty");
  }
  return { id, publicKey };
}

/** Converts a validated V2 JSON key registry to its CBOR-native representation. */
export function signingKeyV2ToCBOR(
  input: MUIDV2SigningKeyJSON,
): MUIDV2SigningKeyCBOR {
  assertSafeInputGraph(input, "signingKey");
  const record = asRecord(input, "signingKey");
  assertOnlyKeys(record, "signingKey", [
    "version",
    "fingerprint",
    "keysVersion",
    "keys",
  ]);
  if (record.version !== 2) {
    throw new TypeError("signingKey.version must be 2");
  }
  const fingerprint = bytesFromBase64(
    record.fingerprint,
    "signingKey.fingerprint",
    MUID_V2_FINGERPRINT_BYTES,
  );
  if (
    typeof record.keysVersion !== "number" ||
    !Number.isSafeInteger(record.keysVersion) ||
    record.keysVersion < 1 ||
    record.keysVersion > 0xffffffff
  ) {
    throw new TypeError("signingKey.keysVersion must be a positive uint32");
  }
  if (
    !Array.isArray(record.keys) ||
    record.keys.length < 2 ||
    record.keys.length > MAX_MUID_V2_KEYS
  ) {
    throw new TypeError(
      "signingKey.keys must contain between 2 and " + MAX_MUID_V2_KEYS + " entries",
    );
  }

  const keys = record.keys.map((entry, index) =>
    publicKeyEntryToCBOR(entry as MUIDV2PublicKeyEntryJSON, index),
  );
  keys.sort((a, b) => compareText(a.id, b.id));
  for (let i = 1; i < keys.length; i++) {
    if (keys[i - 1].id === keys[i].id) {
      throw new TypeError("signingKey.keys contains duplicate identifier: " + keys[i].id);
    }
  }

  const x25519 = keys.find((entry) => entry.id === KeyId.X25519);
  if (!x25519 || x25519.publicKey.byteLength !== MUID_V2_X25519_PUBLIC_KEY_BYTES) {
    throw new TypeError("signingKey.keys must include a 32-byte classic:x25519 key");
  }
  if (compareBytes(sha256(x25519.publicKey), fingerprint) !== 0) {
    throw new TypeError("signingKey.fingerprint must be SHA-256(classic:x25519 public key)");
  }

  return {
    version: 2,
    fingerprint,
    keysVersion: record.keysVersion,
    keys,
  };
}

/** Validates and converts an untrusted CBOR key registry into its logical V2 JSON representation. */
export function signingKeyV2FromCBOR(input: unknown): MUIDV2SigningKeyJSON {
  const record = asRecord(input, "signingKey");
  assertOnlyKeys(record, "signingKey", [
    "version",
    "fingerprint",
    "keysVersion",
    "keys",
  ]);
  if (
    record.version !== 2 ||
    !Array.isArray(record.keys) ||
    !(record.fingerprint instanceof Uint8Array)
  ) {
    throw new TypeError("CBOR signingKey must use schema version 2 and contain byte-string keys");
  }
  const keys = record.keys.map((entryValue, index) => {
    const entry = asRecord(entryValue, "signingKey.keys[" + index + "]");
    assertOnlyKeys(entry, "signingKey.keys[" + index + "]", ["id", "publicKey"]);
    if (!(entry.publicKey instanceof Uint8Array)) {
      throw new TypeError("signingKey.keys[" + index + "].publicKey must be a CBOR byte string");
    }
    return {
      id: requiredKeyId(entry.id, "signingKey.keys[" + index + "].id"),
      publicKey: bytesToBase64(entry.publicKey),
    };
  });
  const result: MUIDV2SigningKeyJSON = {
    version: 2,
    fingerprint: bytesToBase64(record.fingerprint),
    keysVersion: record.keysVersion as number,
    keys,
  };
  signingKeyV2ToCBOR(result);
  return {
    ...result,
    keys: [...result.keys].sort((a, b) => compareText(a.id, b.id)),
  };
}

function validatePrivateInfo(
  input: MUIDPrivateInfoEnvelopeJSON | undefined,
  signingKey: MUIDV2SigningKeyCBOR,
): MUIDV2PrivateInfoCBOR | undefined {
  const fingerprint = bytesToBase64(signingKey.fingerprint);
  const x25519Entry = signingKey.keys.find((entry) => entry.id === KeyId.X25519);
  if (!x25519Entry) throw new TypeError("signingKey must contain classic:x25519");
  const x25519PublicKey = bytesToBase64(x25519Entry.publicKey);
  if (input === undefined) return undefined;
  const record = asRecord(input, "privateInfo");
  if (record.plaintext !== undefined) {
    throw new TypeError("privateInfo must not contain plaintext");
  }

  if (record.format === "mjkmsg-v1") {
    assertOnlyKeys(record, "privateInfo", ["format", "bytes"]);
    if (typeof record.bytes !== "string") {
      throw new TypeError("privateInfo.bytes must be canonical Base64 MJKMSG V1 bytes");
    }
    const bytes = bytesFromBase64(record.bytes, "privateInfo.bytes");
    const envelope = MajikEnvelope.fromMJKMSG(bytes);
    const registeredKemKey = signingKey.keys.find(
      (entry) => entry.id === envelope.kemKeyId,
    );
    const addressedToIdentity = envelope.data.recipients.some((recipient) =>
      recipient.identityFingerprint === fingerprint &&
      recipient.identityPublicKey === x25519PublicKey &&
      bytesToBase64(recipient.keyAgreementPublicKey) === x25519PublicKey &&
      !!registeredKemKey &&
      equalBytes(
        computeMJKMSGV1KemPublicKeyFingerprint({
          publicKey: registeredKemKey.publicKey,
          keyId: envelope.kemKeyId,
          suiteId: envelope.suiteId,
        }),
        recipient.kemKeyFingerprint,
      ),
    );
    if (!addressedToIdentity) {
      throw new TypeError("MJKMSG V1 privateInfo must include the identity's bound X25519 recipient");
    }
    return { format: "mjkmsg-v1", bytes };
  }

  const envelope = envelopeToCBOR(input as MUIDPrivateInfoJSON);
  if ((input as MUIDPrivateInfoJSON).fingerprint !== fingerprint) {
    throw new TypeError("privateInfo.fingerprint must match signingKey.fingerprint");
  }
  return envelope;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index++) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

function privateInfoFromCBOR(input: unknown): MUIDPrivateInfoEnvelopeJSON {
  const record = asRecord(input, "privateInfo");
  if (record.format === "mjkmsg-v1") {
    assertOnlyKeys(record, "privateInfo", ["format", "bytes"]);
    if (!(record.bytes instanceof Uint8Array) || record.bytes.byteLength === 0) {
      throw new TypeError("MJKMSG V1 privateInfo.bytes must be a non-empty CBOR byte string");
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

function appendPrivateInfoTranscript(
  chunks: Uint8Array[],
  input: MUIDV2PrivateInfoCBOR | undefined,
): void {
  if (!input) {
    chunks.push(new Uint8Array([0]));
    return;
  }
  if ("format" in input) {
    // Distinct discriminator: old V3 transcripts retain their original bytes.
    chunks.push(new Uint8Array([2]));
    appendLengthPrefixed(chunks, input.bytes);
    return;
  }

  chunks.push(new Uint8Array([1]));
  appendUint32(chunks, input.version);
  appendLengthPrefixed(chunks, input.fingerprint);
  appendLengthPrefixed(chunks, input.payload.iv);
  appendLengthPrefixed(chunks, input.payload.ciphertext);

  if ("mlKemCipherText" in input.payload) {
    chunks.push(new Uint8Array([1]));
    appendLengthPrefixed(chunks, input.payload.mlKemCipherText);
    return;
  }

  chunks.push(new Uint8Array([2]));
  const entries = [...input.payload.keys].sort((a, b) =>
    compareBytes(a.fingerprint, b.fingerprint),
  );
  appendUint32(chunks, entries.length);
  for (const entry of entries) {
    appendLengthPrefixed(chunks, entry.fingerprint);
    appendLengthPrefixed(chunks, entry.mlKemCipherText);
    appendLengthPrefixed(chunks, entry.encryptedAesKey);
  }
}

/**
 * Build the stable, domain-separated identity transcript signed by a MUID V2
 * identity attestation. It is independent of JSON and CBOR map ordering.
 */
export function buildMUIDV2IdentityTranscript(
  input: MUIDV2IdentityInput,
): Uint8Array {
  assertSafeInputGraph(input, "MUID V2 identity input");
  const record = asRecord(input, "MUID V2 identity input");
  assertOnlyKeys(record, "MUID V2 identity input", [
    "id",
    "userId",
    "accountId",
    "username",
    "createdAt",
    "signingKey",
    "privateInfo",
  ]);
  const id = requiredText(record.id, "id", MAX_MUID_V2_ID_CHARS);
  const userId = requiredText(record.userId, "userId", MAX_MUID_V2_ID_CHARS);
  const accountId = requiredText(record.accountId, "accountId", MAX_MUID_V2_ID_CHARS);
  const username = record.username === null
    ? null
    : requiredText(record.username, "username", MAX_MUID_V2_ID_CHARS);
  const createdAt = requiredTimestamp(record.createdAt, "createdAt");
  const signingKey = signingKeyV2ToCBOR(
    record.signingKey as MUIDV2SigningKeyJSON,
  );
  const fingerprint = bytesToBase64(signingKey.fingerprint);
  const privateInfo = validatePrivateInfo(
    record.privateInfo as MUIDPrivateInfoEnvelopeJSON | undefined,
    signingKey,
  );

  const chunks: Uint8Array[] = [TRANSCRIPT_DOMAIN];
  appendLengthPrefixed(chunks, UTF8.encode(id));
  appendLengthPrefixed(chunks, UTF8.encode(userId));
  appendLengthPrefixed(chunks, UTF8.encode(accountId));
  if (username === null) {
    chunks.push(new Uint8Array([0]));
  } else {
    chunks.push(new Uint8Array([1]));
    appendLengthPrefixed(chunks, UTF8.encode(username));
  }
  appendLengthPrefixed(chunks, UTF8.encode(createdAt));
  appendLengthPrefixed(chunks, signingKey.fingerprint);
  appendUint32(chunks, signingKey.keysVersion);
  appendUint32(chunks, signingKey.keys.length);
  for (const entry of signingKey.keys) {
    appendLengthPrefixed(chunks, UTF8.encode(entry.id));
    appendLengthPrefixed(chunks, entry.publicKey);
  }
  appendPrivateInfoTranscript(chunks, privateInfo);
  return concatenate(chunks);
}

function validateSignature(
  input: unknown,
  signingKey: MUIDV2SigningKeyCBOR,
  transcript: Uint8Array,
): MajikSignatureRecordV2 {
  // Enforce the MUID protocol boundary before the dependency parses any
  // migrated V1 signature shape. V2 artifacts never accept V1 payloads.
  const signatureInput = asRecord(input, "signature");
  if (signatureInput.version !== 2 || signatureInput.payloadVersion !== 2) {
    throw new TypeError(
      "MUID V2 requires a Majik Signature V2 payloadVersion 2 record",
    );
  }
  const signature = MajikSignatureRecordV2.fromJSON(input);
  const json = signature.toJSON();
  if (json.payloadVersion !== 2) {
    throw new TypeError("MUID V2 requires a Majik Signature V2 payloadVersion 2 record");
  }
  if (json.signerId !== bytesToBase64(signingKey.fingerprint)) {
    throw new TypeError("signature.signerId must match signingKey.fingerprint");
  }

  const registered = new Map(signingKey.keys.map((entry) => [
    entry.id,
    bytesToBase64(entry.publicKey),
  ]));
  for (const entry of json.keys) {
    if (registered.get(entry.id) !== entry.publicKey) {
      throw new TypeError(
        "signature.keys public key does not match signingKey entry: " + entry.id,
      );
    }
  }
  for (const entry of json.signatures) {
    if (!json.keys.some((key) => key.id === entry.alg)) {
      throw new TypeError("signature algorithm has no matching public key: " + entry.alg);
    }
  }

  const declaredHash = MajikHash.fromJSON(json.contentHash);
  const actualHash = MajikHash.digest(transcript, declaredHash.alg);
  if (!declaredHash.equals(actualHash)) {
    throw new TypeError("signature.contentHash does not commit to the MUID V2 identity transcript");
  }
  return signature;
}

/** Encodes a validated MUID V2 document into the CBOR-native payload structure. */
export function muidV2DocumentToCBOR(
  input: MajikUniversalIDMUIDV2JSON,
): MajikUniversalIDMUIDV2CBOR {
  assertSafeInputGraph(input, "MUID V2 payload");
  const record = asRecord(input, "MUID V2 payload");
  assertOnlyKeys(record, "MUID V2 payload", [
    "version",
    "id",
    "userId",
    "accountId",
    "username",
    "createdAt",
    "signingKey",
    "signature",
    "privateInfo",
  ]);
  if (record.version !== MUID_V2_PAYLOAD_VERSION) {
    throw new TypeError("MUID V2 payload version must be 2");
  }
  const id = requiredText(record.id, "id", MAX_MUID_V2_ID_CHARS);
  const userId = requiredText(record.userId, "userId", MAX_MUID_V2_ID_CHARS);
  const accountId = requiredText(record.accountId, "accountId", MAX_MUID_V2_ID_CHARS);
  const username = record.username === null
    ? null
    : requiredText(record.username, "username", MAX_MUID_V2_ID_CHARS);
  const createdAt = requiredTimestamp(record.createdAt, "createdAt");
  const signingKey = signingKeyV2ToCBOR(
    record.signingKey as MUIDV2SigningKeyJSON,
  );
  const fingerprint = bytesToBase64(signingKey.fingerprint);
  const privateInfo = validatePrivateInfo(
    record.privateInfo as MUIDPrivateInfoEnvelopeJSON | undefined,
    signingKey,
  );
  const transcript = buildMUIDV2IdentityTranscript({
    id,
    userId,
    accountId,
    username,
    createdAt,
    signingKey: {
      version: 2,
      fingerprint,
      keysVersion: signingKey.keysVersion,
      keys: signingKey.keys.map((entry) => ({
        id: entry.id,
        publicKey: bytesToBase64(entry.publicKey),
      })),
    },
    ...(record.privateInfo !== undefined
      ? { privateInfo: record.privateInfo as MUIDPrivateInfoEnvelopeJSON }
      : {}),
  });
  const signature = validateSignature(record.signature, signingKey, transcript);
  const signatureBytes = signature.toCBOR();
  if (
    signatureBytes.byteLength === 0 ||
    signatureBytes.byteLength > MAX_MUID_V2_SIGNATURE_BYTES
  ) {
    throw new TypeError("MUID V2 signature record exceeds the maximum supported size");
  }

  return {
    version: MUID_V2_PAYLOAD_VERSION,
    id,
    userId,
    accountId,
    username,
    createdAt,
    signingKey,
    signature: signatureBytes,
    ...(privateInfo !== undefined ? { privateInfo } : {}),
  };
}

/** Decodes and validates an untrusted CBOR payload as a MUID V2 document. */
export function muidV2DocumentFromCBOR(
  input: unknown,
): MajikUniversalIDMUIDV2JSON {
  assertSafeInputGraph(input, "MUID V2 payload");
  const record = asRecord(input, "MUID V2 payload");
  assertOnlyKeys(record, "MUID V2 payload", [
    "version",
    "id",
    "userId",
    "accountId",
    "username",
    "createdAt",
    "signingKey",
    "signature",
    "privateInfo",
  ]);
  if (
    record.version !== MUID_V2_PAYLOAD_VERSION ||
    !(record.signature instanceof Uint8Array) ||
    record.signature.byteLength === 0 ||
    record.signature.byteLength > MAX_MUID_V2_SIGNATURE_BYTES
  ) {
    throw new TypeError("MUID V2 payload version or embedded signature is invalid");
  }
  const signature = MajikSignatureRecordV2.fromCBOR(record.signature);
  const username = record.username === null
    ? null
    : requiredText(record.username, "username", MAX_MUID_V2_ID_CHARS);
  const createdAt = requiredTimestamp(record.createdAt, "createdAt");
  const result: MajikUniversalIDMUIDV2JSON = {
    version: MUID_V2_PAYLOAD_VERSION,
    id: requiredText(record.id, "id", MAX_MUID_V2_ID_CHARS),
    userId: requiredText(record.userId, "userId", MAX_MUID_V2_ID_CHARS),
    accountId: requiredText(record.accountId, "accountId", MAX_MUID_V2_ID_CHARS),
    username,
    createdAt,
    signingKey: signingKeyV2FromCBOR(record.signingKey),
    signature: signature.toJSON(),
    ...(record.privateInfo !== undefined
      ? { privateInfo: privateInfoFromCBOR(record.privateInfo) }
      : {}),
  };

  // Re-run writer validation for cross-field relationships and transcript binding.
  muidV2DocumentToCBOR(result);
  return result;
}

/** Encode one validated V2 payload as a bounded CBOR data item. */
export function encodeMUIDV2CBOR(
  input: MajikUniversalIDMUIDV2JSON,
): Uint8Array {
  const encoded = encodeMUIDCBOR(muidV2DocumentToCBOR(input));
  return Uint8Array.from(encoded);
}

/** Decode and validate one complete V2 payload data item. */
export function decodeMUIDV2CBOR(
  input: Uint8Array,
): MajikUniversalIDMUIDV2JSON {
  return muidV2DocumentFromCBOR(decodeMUIDCBOR(input));
}
