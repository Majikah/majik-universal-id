import { sha256 } from "@noble/hashes/sha2.js";
import { KeyId } from "@majikah/majik-key";
import { describe, expect, it } from "vitest";
import { MajikUniversalIDMUID } from "../../../src/protocol/v1/majik-universal-id-muid.js";
import {
  MUID_CONTAINER_VERSION,
  MUID_HEADER_LENGTH,
  MUID_MAGIC,
  MUID_MAGIC_LENGTH,
} from "../../../src/protocol/v1/muid/constants.js";
import { decodeMUIDCBOR } from "../../../src/protocol/v1/muid/cbor.js";
import type { MajikUniversalIDMUIDCanonicalJSON } from "../../../src/protocol/v1/muid/types.js";
import { bytesToBase64 } from "../../../src/core/utils.js";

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

function makeGroupDocument(): MajikUniversalIDMUIDCanonicalJSON {
  const document = makeDocument();
  const recipientA = b64(32, 0xc1);
  const recipientB = b64(32, 0xc2);
  document.private_info = {
    version: 3,
    fingerprint: document.signing_key.fingerprint,
    payload: {
      iv: b64(12, 0x10),
      ciphertext: b64(64, 0x20),
      keys: [
        {
          fingerprint: recipientB,
          mlKemCipherText: b64(1088, 0x30),
          encryptedAesKey: b64(32, 0x40),
        },
        {
          fingerprint: recipientA,
          mlKemCipherText: b64(1088, 0x50),
          encryptedAesKey: b64(32, 0x60),
        },
      ],
    },
  };
  return document;
}

describe("MUID v1 protocol foundation", () => {
  it("writes the fixed header and big-endian payload length", () => {
    const artifact = MajikUniversalIDMUID.fromDocument(makeDocument());
    const bytes = artifact.toBytes();

    expect(Array.from(bytes.slice(0, MUID_MAGIC_LENGTH))).toEqual(MUID_MAGIC);
    expect(bytes[MUID_MAGIC_LENGTH]).toBe(MUID_CONTAINER_VERSION);
    expect(bytes[MUID_MAGIC_LENGTH + 1]).toBe(0);

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    expect(view.getUint32(MUID_MAGIC_LENGTH + 2, false)).toBe(
      bytes.byteLength - MUID_HEADER_LENGTH,
    );
  });

  it("round-trips through Uint8Array and Blob inputs", async () => {
    const artifact = MajikUniversalIDMUID.fromDocument(makeDocument());
    const bytes = artifact.toBytes();

    const fromBytes = await MajikUniversalIDMUID.from(bytes);
    const fromBlob = await MajikUniversalIDMUID.from(artifact.toBlob());

    expect(fromBytes.toJSON()).toEqual(artifact.toJSON());
    expect(fromBlob.toJSON()).toEqual(artifact.toJSON());
    expect(await MajikUniversalIDMUID.isMUID(bytes)).toBe(true);
    expect(await MajikUniversalIDMUID.getVersion(bytes)).toBe(1);
  });

  it("encodes public keys, compact signature values and envelope data as byte strings", () => {
    const artifact = MajikUniversalIDMUID.fromDocument(makeDocument());
    const payload = decodeMUIDCBOR(artifact.toCBOR()) as Record<string, any>;

    expect(payload.signing_key.fingerprint).toBeInstanceOf(Uint8Array);
    expect(
      payload.signing_key.keys.every(
        (entry: any) => entry.publicKey instanceof Uint8Array,
      ),
    ).toBe(true);

    expect(payload.signature.signerId).toBeInstanceOf(Uint8Array);
    expect(payload.signature.contentHash).toBeInstanceOf(Uint8Array);
    expect(payload.signature.edSignature).toBeInstanceOf(Uint8Array);
    expect(payload.signature.mlDsaSignature.byteLength).toBe(4627);

    expect(payload.private_info.fingerprint).toBeInstanceOf(Uint8Array);
    expect(payload.private_info.payload.iv).toBeInstanceOf(Uint8Array);
    expect(payload.private_info.payload.ciphertext).toBeInstanceOf(Uint8Array);
    expect(payload.private_info.payload.mlKemCipherText).toBeInstanceOf(
      Uint8Array,
    );
  });

  it("supports group-recipient MajikEnvelope payloads", async () => {
    const artifact = MajikUniversalIDMUID.fromDocument(makeGroupDocument());
    const payload = decodeMUIDCBOR(artifact.toCBOR()) as Record<string, any>;

    expect(payload.private_info.payload.keys).toHaveLength(2);
    for (const recipient of payload.private_info.payload.keys) {
      expect(recipient.fingerprint).toBeInstanceOf(Uint8Array);
      expect(recipient.mlKemCipherText).toBeInstanceOf(Uint8Array);
      expect(recipient.encryptedAesKey).toBeInstanceOf(Uint8Array);
    }

    const restored = await MajikUniversalIDMUID.from(artifact.toBytes());
    expect(restored.toJSON().private_info).toEqual(
      artifact.toJSON().private_info,
    );
  });

  it("never serializes MajikEnvelope plaintext", () => {
    const document = makeDocument();
    (document.private_info as any).plaintext = "must never be serialized";
    const artifact = MajikUniversalIDMUID.fromDocument(document);
    const payload = decodeMUIDCBOR(artifact.toCBOR()) as Record<string, any>;

    expect((artifact.toJSON().private_info as any).plaintext).toBeUndefined();
    expect(payload.private_info.plaintext).toBeUndefined();
  });

  it("uses registered Majik Key namespaces and exposes instance/static public-key extraction", async () => {
    const document = makeDocument();
    const publicKey = new Uint8Array(800).fill(0xdd);
    document.signing_key.keys.push({
      id: KeyId.ML_KEM_512,
      publicKey: bytesToBase64(publicKey),
    });

    const artifact = MajikUniversalIDMUID.fromDocument(document);
    expect(artifact.getPublicKey(KeyId.ML_KEM_512)).toEqual(publicKey);
    expect(artifact.getPublicKeys()).toContainEqual({
      id: KeyId.ML_KEM_512,
      publicKey,
    });

    const bytes = artifact.toBytes();
    expect(
      await MajikUniversalIDMUID.getPublicKey(bytes, KeyId.ML_KEM_512),
    ).toEqual(publicKey);
    expect(
      await MajikUniversalIDMUID.getPublicKeys(bytes),
    ).toContainEqual({ id: KeyId.ML_KEM_512, publicKey });

    const unknownNamespace = makeDocument();
    (unknownNamespace.signing_key.keys[0] as any).id = "pq:future-signature-1";
    expect(() => MajikUniversalIDMUID.fromDocument(unknownNamespace)).toThrow(
      /registered.*KeyId namespace/i,
    );
  });

  it("allows the private_info field to be absent", () => {
    const document = makeDocument();
    delete document.private_info;
    expect(
      MajikUniversalIDMUID.fromDocument(document).toJSON().private_info,
    ).toBeUndefined();
  });

  it("rejects a signer fingerprint that differs from the key-set fingerprint", () => {
    const document = makeDocument();
    document.signature.signerId = b64(32, 0xfe);
    expect(() => MajikUniversalIDMUID.fromDocument(document)).toThrow(
      /signerId must match/,
    );
  });

  it("rejects duplicate, missing-core and incorrectly sized known keys", () => {
    const duplicate = makeDocument();
    duplicate.signing_key.keys.push(duplicate.signing_key.keys[0]);
    expect(() => MajikUniversalIDMUID.fromDocument(duplicate)).toThrow(
      /Duplicate/,
    );

    const missingCore = makeDocument();
    missingCore.signing_key.keys = missingCore.signing_key.keys.filter(
      (entry) => entry.id !== "pq:ml-kem-768",
    );
    expect(() => MajikUniversalIDMUID.fromDocument(missingCore)).toThrow(
      /Missing required/,
    );

    const wrongSize = makeDocument();
    wrongSize.signing_key.keys.find(
      (entry) => entry.id === "classic:ed25519",
    )!.publicKey = b64(31, 0x33);
    expect(() => MajikUniversalIDMUID.fromDocument(wrongSize)).toThrow(
      /must be 32 bytes/,
    );
  });

  it("rejects malformed framing, unsupported versions, flags and trailing bytes", async () => {
    const bytes = MajikUniversalIDMUID.fromDocument(makeDocument()).toBytes();

    const badMagic = Uint8Array.from(bytes);
    badMagic[0] ^= 0xff;
    await expect(MajikUniversalIDMUID.from(badMagic)).rejects.toThrow(/magic/);
    expect(await MajikUniversalIDMUID.isMUID(badMagic)).toBe(false);

    const badVersion = Uint8Array.from(bytes);
    badVersion[MUID_MAGIC_LENGTH] = 2;
    await expect(MajikUniversalIDMUID.from(badVersion)).rejects.toThrow(
      /Unsupported MUID container version/,
    );

    const badFlags = Uint8Array.from(bytes);
    badFlags[MUID_MAGIC_LENGTH + 1] = 1;
    await expect(MajikUniversalIDMUID.from(badFlags)).rejects.toThrow(
      /reserved header byte/,
    );

    const trailing = new Uint8Array(bytes.byteLength + 1);
    trailing.set(bytes);
    await expect(MajikUniversalIDMUID.from(trailing)).rejects.toThrow(
      /length mismatch/,
    );
    await expect(
      MajikUniversalIDMUID.from(bytes.subarray(0, 7)),
    ).rejects.toThrow(/shorter than/);
  });

  it("rejects invalid envelope cryptographic byte lengths", () => {
    const document = makeDocument();
    document.private_info!.payload = {
      iv: b64(11, 0x01),
      ciphertext: b64(32, 0x02),
      mlKemCipherText: b64(1088, 0x03),
    };
    expect(() => MajikUniversalIDMUID.fromDocument(document)).toThrow(
      /iv must be 12 bytes/,
    );
  });
});
