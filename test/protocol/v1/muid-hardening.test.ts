import { sha256 } from "@noble/hashes/sha2.js";
import { beforeAll, describe, expect, it } from "vitest";
import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";
import { MajikUser } from "@thezelijah/majik-user";
import { MajikUniversalID } from "../../../src/protocol/v1/majik-universal-id.js";
import { MajikUniversalIDMUID } from "../../../src/protocol/v1/majik-universal-id-muid.js";
import {
  MAX_MUID_CBOR_DEPTH,
  MAX_MUID_ENVELOPE_RECIPIENTS,
  MAX_MUID_FILE_BYTES,
  MAX_MUID_JSON_BYTES,
  MUID_HEADER_LENGTH,
} from "../../../src/protocol/v1/muid/constants.js";
import { decodeMUIDCBOR } from "../../../src/protocol/v1/muid/cbor.js";
import type { MajikUniversalIDMUIDCanonicalJSON } from "../../../src/protocol/v1/muid/types.js";
import { SignatureAlgorithm } from "../../../src/core/enums.js";
import {
  computeIDHash,
  bytesToBase64,
  objectToBase64,
} from "../../../src/core/utils.js";
import { getTestKey } from "../../helpers/crypto.js";

function b64(length: number, fill: number): string {
  return bytesToBase64(new Uint8Array(length).fill(fill));
}

function makeDocument(): MajikUniversalIDMUIDCanonicalJSON {
  const x25519Raw = new Uint8Array(32).fill(0x22);
  const fingerprint = bytesToBase64(sha256(x25519Raw));
  return {
    version: 1,
    id: "0194f8b0-1234-7000-8000-123456789abc",
    signing_key: {
      version: 1,
      fingerprint,
      keysVersion: 1,
      keys: [
        { id: "pq:ml-dsa-87", publicKey: b64(2592, 0x44) },
        { id: "classic:x25519", publicKey: bytesToBase64(x25519Raw) },
        { id: "pq:ml-kem-768", publicKey: b64(1184, 0x55) },
        { id: "classic:ed25519", publicKey: b64(32, 0x33) },
      ],
    },
    signature: {
      v: 1,
      signerId: fingerprint,
      contentHash: b64(32, 0x66),
      contentType: "application/vnd.majikah.muid",
      timestamp: "2026-12-04T00:00:00.000Z",
      edSignature: b64(64, 0x77),
      mlDsaSignature: b64(4627, 0x88),
      allowlistHash: b64(32, 0x99),
      versionChainHash: b64(32, 0xaa),
      sessionContextHash: b64(32, 0xbb),
    },
    private_info: {
      version: 3,
      fingerprint,
      payload: {
        iv: b64(12, 0x01),
        ciphertext: b64(32, 0x02),
        mlKemCipherText: b64(1088, 0x03),
      },
    },
  };
}

function setupUser(): MajikUser {
  const user = MajikUser.initialize(
    "muid-hardening@majikah.solutions",
    "MUID Hardening",
    "muid-hardening",
  );
  user.updateMetadata({
    name: { first_name: "MUID", last_name: "Hardening" },
    birthdate: "1990-01-01",
    gender: "Male",
  });
  user.updateSettings({
    system: { isRestricted: false },
    notifications: true,
  });
  return user;
}

describe("MUID parser and untrusted-input hardening", () => {
  it("rejects empty, malformed, truncated, deeply nested and trailing CBOR", () => {
    expect(() => decodeMUIDCBOR(new Uint8Array())).toThrow();
    expect(() => decodeMUIDCBOR(new Uint8Array([0xff]))).toThrow(/break/i);
    expect(() => decodeMUIDCBOR(new Uint8Array([0x45, 0x01]))).toThrow();

    const deeplyNested = new Uint8Array(MAX_MUID_CBOR_DEPTH + 2);
    deeplyNested.fill(0x81, 0, MAX_MUID_CBOR_DEPTH + 1);
    deeplyNested[deeplyNested.length - 1] = 0x00;
    expect(() => decodeMUIDCBOR(deeplyNested)).toThrow(/nesting depth/i);

    const artifact =
      MajikUniversalIDMUID.fromDocument(makeDocument()).toBytes();
    const payload = artifact.subarray(MUID_HEADER_LENGTH);
    const trailing = new Uint8Array(payload.length + 1);
    trailing.set(payload);
    trailing[trailing.length - 1] = 0x00;
    expect(() => decodeMUIDCBOR(trailing)).toThrow(/trailing/i);
  });

  it("reads only a selected byte view and rejects invalid UTF-8 CBOR text", () => {
    // CBOR text string, length one, followed by an invalid UTF-8 byte.
    expect(() => decodeMUIDCBOR(new Uint8Array([0x61, 0xff]))).toThrow(
      /UTF-8/i,
    );

    const artifact = MajikUniversalIDMUID.fromDocument(makeDocument()).toCBOR();
    const backing = new Uint8Array(artifact.length + 12);
    backing.fill(0xff);
    backing.set(artifact, 6);
    const view = backing.subarray(6, 6 + artifact.length);
    expect(decodeMUIDCBOR(view)).toEqual(decodeMUIDCBOR(artifact));
  });

  it("rejects oversized files before reading their payload", async () => {
    const oversized = new Uint8Array(MAX_MUID_FILE_BYTES + 1);
    await expect(MajikUniversalIDMUID.from(oversized)).rejects.toThrow(
      /maximum supported size/i,
    );
    await expect(
      MajikUniversalIDMUID.from(
        new Blob([new Uint8Array(MAX_MUID_FILE_BYTES + 1)]),
      ),
    ).rejects.toThrow(/maximum supported size/i);
  });

  it("rejects unknown fields, accessor-backed maps and control-character metadata", () => {
    const extraRootField = {
      ...makeDocument(),
      injected: "must not be ignored",
    };
    expect(() =>
      MajikUniversalIDMUID.fromDocument(extraRootField as any),
    ).toThrow(/unsupported field/i);

    const accessorDocument = makeDocument();
    Object.defineProperty(accessorDocument.signing_key, "fingerprint", {
      enumerable: true,
      get() {
        throw new Error("getter must never run");
      },
    });
    expect(() => MajikUniversalIDMUID.fromDocument(accessorDocument)).toThrow(
      /data property/i,
    );

    const injectedContentType = makeDocument();
    injectedContentType.signature.contentType =
      "application/pdf\r\nX-Injected: yes";
    expect(() =>
      MajikUniversalIDMUID.fromDocument(injectedContentType),
    ).toThrow(/control characters/i);

    const invalidTimestamp = makeDocument();
    invalidTimestamp.signature.timestamp = "not-a-timestamp";
    expect(() => MajikUniversalIDMUID.fromDocument(invalidTimestamp)).toThrow(
      /ISO 8601/i,
    );
  });

  it("rejects malformed Base64, unknown Majik Key namespaces and oversized key sets", () => {
    const malformed = makeDocument();
    malformed.signing_key.keys[0]!.publicKey = "A".repeat(44);
    expect(() => MajikUniversalIDMUID.fromDocument(malformed)).toThrow();

    const unknownNamespace = makeDocument();
    (unknownNamespace.signing_key.keys[0] as any).id = "pq:future-key";
    expect(() => MajikUniversalIDMUID.fromDocument(unknownNamespace)).toThrow(
      /registered.*KeyId namespace/i,
    );

    const tooManyKeys = makeDocument();
    tooManyKeys.signing_key.keys = Array.from({ length: 65 }, (_, index) => ({
      id: "pq:ml-kem-512",
      publicKey: b64(32, index),
    })) as any;
    expect(() => MajikUniversalIDMUID.fromDocument(tooManyKeys)).toThrow(
      /between 1 and 64/i,
    );
  });

  it("rejects a key-set fingerprint that does not hash its X25519 public key", () => {
    const inconsistent = makeDocument();
    const replacementFingerprint = b64(32, 0x7a);
    inconsistent.signing_key.fingerprint = replacementFingerprint;
    inconsistent.signature.signerId = replacementFingerprint;
    inconsistent.private_info!.fingerprint = replacementFingerprint;
    expect(() => MajikUniversalIDMUID.fromDocument(inconsistent)).toThrow(
      /SHA-256 fingerprint/i,
    );
  });

  it("caps group-recipient count and rejects duplicate recipient fingerprints", () => {
    const oversized = makeDocument();
    oversized.private_info!.payload = {
      iv: b64(12, 1),
      ciphertext: b64(32, 2),
      keys: Array.from(
        { length: MAX_MUID_ENVELOPE_RECIPIENTS + 1 },
        (_, i) => ({
          fingerprint: b64(32, i),
          mlKemCipherText: b64(1088, 3),
          encryptedAesKey: b64(32, 4),
        }),
      ),
    };
    expect(() => MajikUniversalIDMUID.fromDocument(oversized)).toThrow(
      /between 1 and 128 recipients/i,
    );

    const duplicate = makeDocument();
    duplicate.private_info!.payload = {
      iv: b64(12, 1),
      ciphertext: b64(32, 2),
      keys: [
        {
          fingerprint: b64(32, 7),
          mlKemCipherText: b64(1088, 3),
          encryptedAesKey: b64(32, 4),
        },
        {
          fingerprint: b64(32, 7),
          mlKemCipherText: b64(1088, 5),
          encryptedAesKey: b64(32, 6),
        },
      ],
    };
    expect(() => MajikUniversalIDMUID.fromDocument(duplicate)).toThrow(
      /Duplicate private-info envelope recipient/i,
    );
  });

  it("does not mutate caller documents and returns detached JSON copies", async () => {
    const document = makeDocument();
    const artifact = MajikUniversalIDMUID.fromDocument(document);
    const before = JSON.stringify(artifact.toJSON());

    document.signing_key.keys[0]!.publicKey = b64(2592, 0x99);
    expect(JSON.stringify(artifact.toJSON())).toBe(before);
    expect(artifact.toJSON().signing_key.keys[0]?.publicKey).not.toBe(
      b64(2592, 0x99),
    );

    const copy = artifact.toJSON();
    copy.signing_key.keys[0]!.publicKey = b64(2592, 0x88);
    expect(artifact.toJSON().signing_key.keys[0]?.publicKey).not.toBe(
      b64(2592, 0x88),
    );
  });
});

describe("MajikUniversalID JSON ingress hardening and legacy compatibility", () => {
  let key: MajikKey;
  let user: MajikUser;

  beforeAll(async () => {
    [key] = await Promise.all([getTestKey()]);
    user = setupUser();
  }, 120000);

  async function makeLegacyJSON() {
    const current = await MajikUniversalID.create(user, key, {
      account_id: "muid-hardening-account",
      username: "muid-hardening",
    });
    const legacy = current.toJSON();
    delete legacy.identity_version;
    delete legacy.signing_key_set;

    legacy.hash = computeIDHash(legacy.id, legacy.user_id, legacy.timestamp, {
      x25519_public_key: legacy.signing_key.x25519_public_key,
      ed_public_key: legacy.signing_key.ed_public_key,
      ml_kem_public_key: legacy.signing_key.ml_kem_public_key,
      ml_dsa_public_key: legacy.signing_key.ml_dsa_public_key,
    });

    const canonicalPayload = JSON.stringify({
      id: legacy.id,
      user_id: legacy.user_id,
      timestamp: legacy.timestamp,
      hash: legacy.hash,
    });
    const signed = await MajikSignature.v1.sign(canonicalPayload, key, {
      contentType: "application/majikid",
      timestamp: legacy.timestamp,
    });
    const signatureJSON = signed.toJSON();

    legacy.signature = {
      algorithm: SignatureAlgorithm.HYBRID_ED25519_ML_DSA_87,
      signer_fingerprint: signatureJSON.signerId,
      signer_ed_public_key: signatureJSON.signerEdPublicKey,
      signer_ml_dsa_public_key: signatureJSON.signerMlDsaPublicKey,
      content_hash: signatureJSON.contentHash,
      ed_signature: signatureJSON.edSignature,
      ml_dsa_signature: signatureJSON.mlDsaSignature,
      signed_fields: ["id", "user_id", "timestamp", "hash"],
      signed_at: signatureJSON.timestamp,
      serialized_envelope: objectToBase64(signatureJSON),
    };
    return legacy;
  }

  it("continues to parse legacy v1 JSON as an object, JSON string and Base64", async () => {
    const legacy = await makeLegacyJSON();

    const fromObject = await MajikUniversalID.fromJSON(legacy);
    const fromString = await MajikUniversalID.fromJSON(JSON.stringify(legacy));
    const fromBase64 = await MajikUniversalID.fromBase64(
      objectToBase64(legacy),
    );

    for (const restored of [fromObject, fromString, fromBase64]) {
      expect(restored.identityVersion).toBe(1);
      expect(restored.id).toBe(legacy.id);
      expect(restored.hash).toBe(legacy.hash);
      expect(restored.toJSON().identity_version).toBeUndefined();
    }
  });

  it("rejects oversized and deeply nested JSON before domain reconstruction", async () => {
    await expect(
      MajikUniversalID.fromJSON(" ".repeat(MAX_MUID_JSON_BYTES + 1)),
    ).rejects.toThrow();

    const nested = '{ "nested":'.repeat(40) + "null" + "}".repeat(40);
    await expect(MajikUniversalID.fromJSON(nested)).rejects.toThrow(
      /nesting depth/i,
    );

    const oversizedBase64 = "A".repeat(
      Math.ceil(MAX_MUID_JSON_BYTES / 3) * 4 + 4,
    );
    await expect(
      MajikUniversalID.fromBase64(oversizedBase64),
    ).rejects.toThrow();
  });

  it("rejects cyclic, accessor-backed and prototype-polluting object inputs", async () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    await expect(MajikUniversalID.fromJSON(cyclic as any)).rejects.toThrow(
      /cyclic/i,
    );

    const getterInput = {} as Record<string, unknown>;
    Object.defineProperty(getterInput, "id", {
      enumerable: true,
      get() {
        throw new Error("getter must never run");
      },
    });
    await expect(MajikUniversalID.fromJSON(getterInput as any)).rejects.toThrow(
      /data property/i,
    );

    const polluted = JSON.parse(
      '{"__proto__":{"polluted":true},"id":"legacy"}',
    );
    await expect(MajikUniversalID.fromJSON(polluted as any)).rejects.toThrow(
      /forbidden property/i,
    );
    expect(({} as any).polluted).toBeUndefined();
  });
});
