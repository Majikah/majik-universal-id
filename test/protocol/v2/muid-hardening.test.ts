import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import {
  HASH_ALGORITHM_ID,
  MajikSignature,
} from "@majikah/majik-signature";
import { getTestKey } from "../../helpers/crypto";
import {
  MUID_V2_HEADER_LENGTH,
  MAX_MUID_V2_FILE_BYTES,
  MAX_MUID_V2_PAYLOAD_BYTES,
} from "../../../src/protocol/v2/constants.js";
import {
  MAX_MUID_CBOR_DEPTH,
  MAX_MUID_CBOR_ITEMS,
} from "../../../src/protocol/v1/muid/constants.js";
import {
  MajikUniversalIDMUIDV2,
  buildMUIDV2IdentityTranscript,
} from "../../../src/protocol/v2/index.js";
import type {
  MajikUniversalIDMUIDV2JSON,
  MUIDV2SigningKeyJSON,
} from "../../../src/protocol/v2/types.js";

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function requiredPublicKey(key: MajikKey, id: KeyId): Uint8Array {
  const bytes = key.getPublicKey(id);
  if (!(bytes instanceof Uint8Array)) {
    throw new Error("Test key is missing public key: " + id);
  }
  return bytes;
}

async function createV2Artifact(key: MajikKey) {
  const signingKey: MUIDV2SigningKeyJSON = {
    version: 2,
    fingerprint: key.fingerprint,
    keysVersion: 1,
    keys: [
      KeyId.X25519,
      KeyId.ED25519,
      KeyId.ML_KEM_768,
      KeyId.ML_DSA_87,
    ].map((id) => ({
      id,
      publicKey: bytesToBase64(requiredPublicKey(key, id)),
    })),
  };
  const identityClaims = {
    id: "muid-hardening-v2",
    userId: "user-hardening-v2",
    accountId: "account-hardening-v2",
    username: "muid-hardening",
    createdAt: "2026-12-13T08:00:00.000Z",
  };
  const transcript = buildMUIDV2IdentityTranscript({
    ...identityClaims,
    signingKey,
  });
  const signature = await MajikSignature.v2.sign(transcript, key, {
    algorithms: [KeyId.ED25519],
    hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
  });
  const artifact = MajikUniversalIDMUIDV2.fromDocument({
    version: 2,
    ...identityClaims,
    signingKey,
    signature: signature.toJSON(),
  });
  return artifact;
}

function cloneDocument(
  artifact: MajikUniversalIDMUIDV2,
): MajikUniversalIDMUIDV2JSON {
  return JSON.parse(JSON.stringify(artifact.toJSON())) as MajikUniversalIDMUIDV2JSON;
}

function wrapPayload(payload: Uint8Array): Uint8Array {
  const output = new Uint8Array(MUID_V2_HEADER_LENGTH + payload.byteLength);
  output.set([0x4d, 0x55, 0x49, 0x44, 2, 0], 0);
  new DataView(output.buffer).setUint32(6, payload.byteLength, false);
  output.set(payload, MUID_V2_HEADER_LENGTH);
  return output;
}

describe("MUID V2 untrusted-input hardening", () => {
  let key: MajikKey;
  let artifact: MajikUniversalIDMUIDV2;
  let validBytes: Uint8Array;

  beforeAll(async () => {
    key = await getTestKey();
    artifact = await createV2Artifact(key);
    validBytes = artifact.toBytes();
  }, 120000);

  it("rejects invalid magic, empty payloads, oversized declared lengths and malformed framing", async () => {
    const badMagic = Uint8Array.from(validBytes);
    badMagic[0] = 0;
    await expect(MajikUniversalIDMUIDV2.from(badMagic)).rejects.toThrow(/magic/i);

    const zeroLength = Uint8Array.from(validBytes);
    new DataView(zeroLength.buffer).setUint32(6, 0, false);
    await expect(MajikUniversalIDMUIDV2.from(zeroLength)).rejects.toThrow(/must not be empty/i);

    const oversizedDeclaration = Uint8Array.from(validBytes.subarray(0, MUID_V2_HEADER_LENGTH));
    new DataView(oversizedDeclaration.buffer).setUint32(6, MAX_MUID_V2_PAYLOAD_BYTES + 1, false);
    await expect(MajikUniversalIDMUIDV2.from(oversizedDeclaration)).rejects.toThrow(/maximum supported size/i);

    await expect(
      MajikUniversalIDMUIDV2.from(validBytes.subarray(0, MUID_V2_HEADER_LENGTH - 1)),
    ).rejects.toThrow(/shorter than its fixed header/i);
  });

  it("bounds byte, ArrayBuffer and Blob reads and honors the selected byte view", async () => {
    const oversized = new Uint8Array(MAX_MUID_V2_FILE_BYTES + 1);
    await expect(MajikUniversalIDMUIDV2.from(oversized)).rejects.toThrow(/maximum supported size/i);

    const padded = new Uint8Array(validBytes.byteLength + 12).fill(0xff);
    padded.set(validBytes, 6);
    const view = padded.subarray(6, 6 + validBytes.byteLength);
    const restoredView = await MajikUniversalIDMUIDV2.from(view);
    expect(restoredView.toJSON()).toEqual(artifact.toJSON());

    const exactBuffer = validBytes.buffer.slice(
      validBytes.byteOffset,
      validBytes.byteOffset + validBytes.byteLength,
    ) as ArrayBuffer;
    expect((await MajikUniversalIDMUIDV2.from(exactBuffer)).toJSON()).toEqual(artifact.toJSON());
    expect((await MajikUniversalIDMUIDV2.from(new Blob([exactBuffer]))).toJSON()).toEqual(artifact.toJSON());
  });

  it("rejects unknown fields, accessors, sparse arrays and array extension properties", () => {
    const unknownRoot = cloneDocument(artifact) as MajikUniversalIDMUIDV2JSON & Record<string, unknown>;
    unknownRoot.injected = true;
    expect(() => MajikUniversalIDMUIDV2.fromDocument(unknownRoot)).toThrow(/unsupported field/i);

    const accessor = cloneDocument(artifact);
    Object.defineProperty(accessor.signingKey, "fingerprint", {
      enumerable: true,
      configurable: true,
      get() {
        throw new Error("getter must never execute");
      },
    });
    expect(() => MajikUniversalIDMUIDV2.fromDocument(accessor)).toThrow(/data property/i);

    const indexedAccessor = cloneDocument(artifact);
    Object.defineProperty(indexedAccessor.signingKey.keys, "0", {
      enumerable: true,
      configurable: true,
      get() {
        throw new Error("array getter must never execute");
      },
    });
    expect(() => MajikUniversalIDMUIDV2.fromDocument(indexedAccessor)).toThrow(/data properties/i);

    const sparse = cloneDocument(artifact);
    delete sparse.signingKey.keys[0];
    expect(() => MajikUniversalIDMUIDV2.fromDocument(sparse)).toThrow(
      /arrays must not contain symbols or extra properties|dense enumerable data properties/i,
    );

    const extended = cloneDocument(artifact);
    (extended.signingKey.keys as unknown as Record<string, unknown>).unexpected = true;
    expect(() => MajikUniversalIDMUIDV2.fromDocument(extended)).toThrow(/extra properties/i);
  });

  it("rejects duplicate and unregistered key identifiers, non-canonical Base64 and oversized keys", () => {
    const duplicate = cloneDocument(artifact);
    duplicate.signingKey.keys[1]!.id = duplicate.signingKey.keys[0]!.id;
    expect(() => MajikUniversalIDMUIDV2.fromDocument(duplicate)).toThrow(/duplicate identifier/i);

    const unknown = cloneDocument(artifact);
    (unknown.signingKey.keys[0] as { id: string }).id = "pq:unregistered-key";
    expect(() => MajikUniversalIDMUIDV2.fromDocument(unknown)).toThrow(/registered Majik Key KeyId/i);

    const invalidBase64 = cloneDocument(artifact);
    invalidBase64.signingKey.keys[0]!.publicKey += "=";
    expect(() => MajikUniversalIDMUIDV2.fromDocument(invalidBase64)).toThrow(/canonical padded Base64/i);

    const oversizedKey = cloneDocument(artifact);
    oversizedKey.signingKey.keys[0]!.publicKey = bytesToBase64(
      new Uint8Array(16 * 1024 + 1),
    );
    expect(() => MajikUniversalIDMUIDV2.fromDocument(oversizedKey)).toThrow(/maximum public-key size/i);

    const oversizedRegistry = cloneDocument(artifact);
    oversizedRegistry.signingKey.keys = Array.from(
      { length: 65 },
      () => ({ ...oversizedRegistry.signingKey.keys[0]! }),
    );
    expect(() => MajikUniversalIDMUIDV2.fromDocument(oversizedRegistry)).toThrow(/between 2 and 64/i);
  });

  it("rejects impossible calendar timestamps instead of accepting Date.parse normalization", () => {
    for (const createdAt of [
      "2026-02-31T08:00:00.000Z",
      "2026-13-01T08:00:00.000Z",
      "2026-12-13T25:00:00.000Z",
      "2026-12-13T08:61:00.000Z",
      "2026-12-13T08:00:00+24:00",
    ]) {
      const document = cloneDocument(artifact);
      document.createdAt = createdAt;
      expect(() => MajikUniversalIDMUIDV2.fromDocument(document)).toThrow(/valid ISO 8601 timestamp/i);
    }
  });

  it("enforces signer, signature-key and algorithm relationships", () => {
    const wrongSigner = cloneDocument(artifact);
    wrongSigner.signature.signerId = bytesToBase64(new Uint8Array(32).fill(0x42));
    expect(() => MajikUniversalIDMUIDV2.fromDocument(wrongSigner)).toThrow(/signerId|fingerprint/i);

    const mismatchedKey = cloneDocument(artifact);
    mismatchedKey.signature.keys[0]!.publicKey = bytesToBase64(new Uint8Array(32).fill(0x42));
    expect(() => MajikUniversalIDMUIDV2.fromDocument(mismatchedKey)).toThrow(/does not match signingKey entry/i);

    const missingAlgorithmKey = cloneDocument(artifact);
    const signatureKeyIds = new Set(missingAlgorithmKey.signature.keys.map((entry) => entry.id));
    const unrepresentedKey = [
      KeyId.ML_DSA_87,
      KeyId.ML_KEM_768,
      KeyId.X25519,
    ].find((id) => !signatureKeyIds.has(id));
    if (!unrepresentedKey) {
      throw new Error("Test signature unexpectedly contains every registered test key");
    }
    missingAlgorithmKey.signature.signatures[0]!.alg = unrepresentedKey;
    expect(() => MajikUniversalIDMUIDV2.fromDocument(missingAlgorithmKey)).toThrow();

    const wrongContentHash = cloneDocument(artifact);
    const currentHash = wrongContentHash.signature.contentHash.hash;
    wrongContentHash.signature.contentHash.hash =
      (currentHash[0] === "0" ? "1" : "0") + currentHash.slice(1);
    expect(() => MajikUniversalIDMUIDV2.fromDocument(wrongContentHash)).toThrow(/contentHash|hash/i);
  });

  it("rejects plaintext private information before attempting envelope parsing", () => {
    const document = cloneDocument(artifact);
    (document as unknown as { privateInfo: unknown }).privateInfo = {
      plaintext: "must never be persisted",
    };
    expect(() => MajikUniversalIDMUIDV2.fromDocument(document)).toThrow(/must not contain plaintext/i);
  });

  it("bounds object-graph cycles, nesting depth and visited item counts", () => {
    const cyclic = cloneDocument(artifact) as MajikUniversalIDMUIDV2JSON & Record<string, unknown>;
    const cycle: Record<string, unknown> = {};
    cycle.self = cycle;
    cyclic.extension = cycle;
    expect(() => MajikUniversalIDMUIDV2.fromDocument(cyclic)).toThrow(/cyclic object reference/i);

    const deeplyNested = cloneDocument(artifact) as MajikUniversalIDMUIDV2JSON & Record<string, unknown>;
    let nested: Record<string, unknown> = {};
    const root = nested;
    for (let index = 0; index <= MAX_MUID_CBOR_DEPTH; index++) {
      const child: Record<string, unknown> = {};
      nested.next = child;
      nested = child;
    }
    deeplyNested.extension = root;
    expect(() => MajikUniversalIDMUIDV2.fromDocument(deeplyNested)).toThrow(/maximum nesting depth/i);

    const tooManyItems = cloneDocument(artifact) as MajikUniversalIDMUIDV2JSON & Record<string, unknown>;
    tooManyItems.extension = new Array(MAX_MUID_CBOR_ITEMS).fill(null);
    expect(() => MajikUniversalIDMUIDV2.fromDocument(tooManyItems)).toThrow(/maximum item count/i);
  });

  it("rejects a bounded deterministic corpus of malformed CBOR payloads", async () => {
    const malformedPayloads = [
      new Uint8Array([0xff]),
      new Uint8Array([0x9f, 0xff]),
      new Uint8Array([0xa1, 0x61, 0x61]),
      new Uint8Array([0x5a, 0xff, 0xff, 0xff, 0xff]),
      new Uint8Array([0x62, 0xc3, 0x28]),
      new Uint8Array([0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
      ...Array.from({ length: 24 }, (_, seed) => {
        let state = (seed + 1) >>> 0;
        const payload = new Uint8Array(12 + (seed % 7));
        for (let index = 0; index < payload.length; index++) {
          state ^= state << 13;
          state ^= state >>> 17;
          state ^= state << 5;
          payload[index] = state & 0xff;
        }
        return payload;
      }),
    ];

    for (const payload of malformedPayloads) {
      await expect(MajikUniversalIDMUIDV2.from(wrapPayload(payload))).rejects.toThrow();
    }
  });
});
