import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";
import { MajikUser } from "@thezelijah/majik-user";

import { MajikUniversalID } from "../../src/majik-universal-id.js";
import { MajikUniversalID as MajikUniversalIDV1 } from "../../src/protocol/v1/majik-universal-id.js";
import { MajikUniversalIDV2 } from "../../src/protocol/v2/majik-universal-id.js";
import { MajikUniversalIDMUID as MajikUniversalIDMUIDV1 } from "../../src/protocol/v1/majik-universal-id-muid.js";
import { MajikUniversalIDMUIDV2 } from "../../src/protocol/v2/majik-universal-id-muid.js";
import { buildMUIDV2IdentityTranscript } from "../../src/protocol/v2/cbor-wire.js";
import type { MUIDV2SigningKeyJSON } from "../../src/protocol/v2/types.js";
import { bytesToBase64 } from "../../src/core/utils.js";
import { getTestKey } from "../helpers/crypto.js";

function makeUser(): MajikUser {
  const user = MajikUser.initialize(
    "muid-orchestrator@majikah.solutions",
    "MUID Orchestrator",
    "muid-orchestrator",
  );
  user.updateMetadata({
    name: { first_name: "MUID", last_name: "Orchestrator" },
    birthdate: "1990-01-01",
    gender: "Male",
  });
  user.updateSettings({
    system: { isRestricted: false },
    notifications: true,
  });
  return user;
}

async function createV2Artifact() {
  const key = await getTestKey();
  const signingKey: MUIDV2SigningKeyJSON = {
    version: 2,
    fingerprint: key.fingerprint,
    keysVersion: 1,
    keys: [
      KeyId.X25519,
      KeyId.ED25519,
      KeyId.ML_KEM_768,
      KeyId.ML_DSA_87,
    ].map((id) => {
      const publicKey = key.getPublicKey(id);
      if (!(publicKey instanceof Uint8Array)) {
        throw new Error("Missing test public key: " + id);
      }
      return { id, publicKey: bytesToBase64(publicKey) };
    }),
  };
  const claims = {
    id: "muid-orchestrator-v2",
    userId: "muid-orchestrator-user",
    accountId: "muid-orchestrator-account",
    username: "orchestrator",
    createdAt: "2026-12-13T08:00:00.000Z",
  };
  const transcript = buildMUIDV2IdentityTranscript({ ...claims, signingKey });
  const signature = await MajikSignature.v2.sign(transcript, key, {
    algorithms: [KeyId.ED25519],
  });
  return MajikUniversalIDMUIDV2.fromDocument({
    version: 2,
    ...claims,
    signingKey,
    signature: signature.toJSON(),
  });
}

describe("version-aware MajikUniversalID orchestrator", () => {
  it("exposes the stable V1 and V2 handlers and defaults root creation to V2", async () => {
    expect(MajikUniversalID.currentProtocolVersion).toBe(2);
    expect(MajikUniversalID.v1).toBe(MajikUniversalIDV1);
    expect(MajikUniversalID.v2).toBe(MajikUniversalIDV2);
    expect(MajikUniversalID.artifacts.v1).toBe(MajikUniversalIDMUIDV1);
    expect(MajikUniversalID.artifacts.v2).toBe(MajikUniversalIDMUIDV2);

    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-orchestrator-account",
    });

    expect(identity.protocolVersion).toBe(2);
    expect(identity).toBeInstanceOf(MajikUniversalID);
    expect(identity).toBeInstanceOf(MajikUniversalID.v2);
  }, 120000);

  it("loads historical V1 JSON through the root facade without changing its protocol", async () => {
    const key = await getTestKey();
    const legacy = await MajikUniversalID.v1.create(makeUser(), key, {
      account_id: "muid-orchestrator-legacy",
    });

    const restored = await MajikUniversalID.fromJSON(legacy.toJSON());

    expect(restored.protocolVersion).toBe(1);
    expect(restored).toBeInstanceOf(MajikUniversalID);
    expect(restored.id).toBe(legacy.id);
    expect(restored.toBundle().version).toBe(1);

    const restoredBundle = await MajikUniversalID.fromBundle(legacy.toBundle());
    expect(restoredBundle.protocolVersion).toBe(1);
    expect(restoredBundle).toBeInstanceOf(MajikUniversalID);
    expect(restoredBundle.id).toBe(legacy.id);
  }, 120000);

  it("keeps the V1 and V2 binary parsers explicit", async () => {
    const v1Bytes = new Uint8Array(
      readFileSync(
        new URL("./v1/fixtures/bundle/sample-muid.muid", import.meta.url),
      ),
    );
    const v1Artifact = await MajikUniversalID.artifacts.v1.from(v1Bytes);
    expect(v1Artifact.toJSON().version).toBe(1);

    const v2Artifact = await createV2Artifact();
    const v2Bytes = v2Artifact.toBytes();
    const v2Restored = await MajikUniversalID.artifacts.v2.from(v2Bytes);
    expect(v2Restored.toJSON().version).toBe(2);

    const unsupported = Uint8Array.from(v2Bytes);
    unsupported[4] = 3;
    await expect(MajikUniversalID.artifacts.v2.from(unsupported)).rejects.toThrow(
      /container version/i,
    );
  }, 120000);
});
