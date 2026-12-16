import { describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { MajikEnvelope } from "@majikah/majik-envelope";
import {
  HASH_ALGORITHM_ID,
  MajikSignature,
} from "@majikah/majik-signature";
import { getTestKey } from "../../helpers/crypto";
import { MajikUniversalIDMUID } from "../../../src/protocol/v1/majik-universal-id-muid";
import {
  MajikUniversalIDMUIDV2,
  buildMUIDV2IdentityTranscript,
} from "../../../src/protocol/v2/index";
import type {
  MUIDV2SigningKeyJSON,
} from "../../../src/protocol/v2/types";
import { muidV2DocumentToCBOR } from "../../../src/protocol/v2/cbor-wire";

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

async function createV2Artifact(
  key: MajikKey,
  privateInfo?: { format: "mjkmsg-v1"; bytes: string },
) {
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
    id: "muid-test-v2",
    userId: "user-test-v2",
    accountId: "account-test-v2",
    username: "muid-tester",
    createdAt: "2026-12-13T08:00:00.000Z",
  };
  const transcript = buildMUIDV2IdentityTranscript({
    ...identityClaims,
    signingKey,
    ...(privateInfo ? { privateInfo } : {}),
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
    ...(privateInfo ? { privateInfo } : {}),
  });
  return { artifact, signingKey, signature };
}

describe("MUID protocol V2 binary artifact", () => {
  it("round-trips a V2 artifact with a non-default hash and signature algorithm", async () => {
    const key = await getTestKey();
    const { artifact, signature } = await createV2Artifact(key);

    expect(signature.toJSON().payloadVersion).toBe(2);
    expect(signature.toJSON().contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(signature.algorithms).toEqual([KeyId.ED25519]);

    const bytes = artifact.toBytes();
    expect(bytes[4]).toBe(2);
    expect(await MajikUniversalIDMUIDV2.getVersion(bytes)).toBe(2);

    const restored = await MajikUniversalIDMUIDV2.from(bytes);
    expect(restored.toJSON()).toEqual(artifact.toJSON());
    expect(restored.getPublicKey(KeyId.X25519)).toEqual(
      key.getPublicKey(KeyId.X25519),
    );

    const verification = await restored.verifyIdentityAttestation();
    expect(verification.valid).toBe(true);
  });

  it("stores MJKMSG V1 private-info as native CBOR bytes and round-trips it", async () => {
    const key = await getTestKey();
    const envelope = await MajikEnvelope.encrypt({
      recipients: [{
        identityFingerprint: key.fingerprint,
        identityPublicKey: key.publicKeyBase64,
        kemPublicKey: requiredPublicKey(key, KeyId.ML_KEM_768),
        keyAgreementPublicKey: requiredPublicKey(key, KeyId.X25519),
      }],
      plaintext: new TextEncoder().encode(JSON.stringify({ profile: "private" })),
      kemKeyId: KeyId.ML_KEM_768,
      contentType: "application/json",
      contentEncoding: "utf-8",
    });
    const privateInfo = {
      format: "mjkmsg-v1" as const,
      bytes: bytesToBase64(envelope.toMJKMSG()),
    };
    const { artifact } = await createV2Artifact(key, privateInfo);
    const payload = muidV2DocumentToCBOR(artifact.toJSON());

    expect(payload.privateInfo).toMatchObject({ format: "mjkmsg-v1" });
    expect(
      payload.privateInfo && "format" in payload.privateInfo
        ? payload.privateInfo.bytes
        : undefined,
    ).toBeInstanceOf(Uint8Array);

    const restored = await MajikUniversalIDMUIDV2.from(artifact.toBytes());
    expect(restored.toJSON().privateInfo).toEqual(privateInfo);
    expect((await restored.verifyIdentityAttestation()).valid).toBe(true);
  });

  it("rejects an identity transcript change after signing", async () => {
    const key = await getTestKey();
    const { artifact } = await createV2Artifact(key);
    const tampered = artifact.toJSON();
    tampered.accountId = "muid-substituted-account";

    expect(() => MajikUniversalIDMUIDV2.fromDocument(tampered)).toThrow(
      /contentHash does not commit to the MUID V2 identity transcript/,
    );
  });

  it("rejects a signing-key fingerprint that does not match X25519", async () => {
    const key = await getTestKey();
    const { artifact } = await createV2Artifact(key);
    const tampered = artifact.toJSON();
    tampered.signingKey.keys.find((entry) => entry.id === KeyId.X25519)!.publicKey =
      bytesToBase64(new Uint8Array(32).fill(7));

    expect(() => MajikUniversalIDMUIDV2.fromDocument(tampered)).toThrow(
      /fingerprint must be SHA-256/,
    );
  });

  it("rejects legacy Signature V1 payloads as MUID V2 attestations", async () => {
    const key = await getTestKey();
    const { artifact } = await createV2Artifact(key);
    const tampered = artifact.toJSON();
    tampered.signature = {
      ...tampered.signature,
      payloadVersion: 1,
    };

    expect(() => MajikUniversalIDMUIDV2.fromDocument(tampered)).toThrow(
      /payloadVersion 2/,
    );
  });

  it("rejects a V2 container when parsed by the frozen V1 reader", async () => {
    const key = await getTestKey();
    const { artifact } = await createV2Artifact(key);

    await expect(MajikUniversalIDMUID.from(artifact.toBytes())).rejects.toThrow(
      /Unsupported MUID container version: 2/,
    );
  });

  it("rejects malformed V2 container headers and trailing bytes", async () => {
    const key = await getTestKey();
    const { artifact } = await createV2Artifact(key);
    const valid = artifact.toBytes();

    const wrongVersion = Uint8Array.from(valid);
    wrongVersion[4] = 1;
    await expect(MajikUniversalIDMUIDV2.from(wrongVersion)).rejects.toThrow(
      /Unsupported MUID container version: 1/,
    );

    const reservedFlags = Uint8Array.from(valid);
    reservedFlags[5] = 1;
    await expect(MajikUniversalIDMUIDV2.from(reservedFlags)).rejects.toThrow(
      /reserved header byte must be zero/,
    );

    const trailing = new Uint8Array(valid.byteLength + 1);
    trailing.set(valid);
    await expect(MajikUniversalIDMUIDV2.from(trailing)).rejects.toThrow(
      /payload length mismatch/,
    );

    await expect(
      MajikUniversalIDMUIDV2.from(valid.subarray(0, valid.byteLength - 1)),
    ).rejects.toThrow(/payload length mismatch/);
  });

  it("uses a domain-separated transcript independent of key-entry order", async () => {
    const key = await getTestKey();
    const { artifact, signingKey } = await createV2Artifact(key);
    const reversed: MUIDV2SigningKeyJSON = {
      ...signingKey,
      keys: [...signingKey.keys].reverse(),
    };

    expect(
      buildMUIDV2IdentityTranscript({
        id: artifact.toJSON().id,
        userId: artifact.toJSON().userId,
        accountId: artifact.toJSON().accountId,
        username: artifact.toJSON().username,
        createdAt: artifact.toJSON().createdAt,
        signingKey: reversed,
      }),
    ).toEqual(artifact.buildIdentityTranscript());
  });

  it("rejects plaintext private information before attempting envelope parsing", async () => {
    const key = await getTestKey();
    const { signingKey } = await createV2Artifact(key);

    expect(() =>
      buildMUIDV2IdentityTranscript({
        id: "muid-test-v2",
        userId: "user-test-v2",
        accountId: "account-test-v2",
        username: "muid-tester",
        createdAt: "2026-12-13T08:00:00.000Z",
        signingKey,
        privateInfo: { plaintext: "must never be persisted" } as never,
      }),
    ).toThrow(/must not contain plaintext/);
  });
});
