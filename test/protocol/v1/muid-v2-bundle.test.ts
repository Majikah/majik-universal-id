import { beforeAll, describe, expect, it } from "vitest";
import { MajikSignature } from "@majikah/majik-signature";
import { MajikUser } from "@thezelijah/majik-user";
import { MajikUniversalID } from "../../../src/protocol/v1/majik-universal-id.js";
import { MajikUniversalIDMUID } from "../../../src/protocol/v1/majik-universal-id-muid.js";
import { SignatureAlgorithm } from "../../../src/core/enums";
import { MajikUniversalIDIntegrityError } from "../../../src/core/errors";
import { computeIDHash, objectToBase64 } from "../../../src/core/utils";
import { getTestKey } from "../../helpers/crypto";

function setupUser(): MajikUser {
  const user = MajikUser.initialize(
    "muid-bundle-test@majikah.solutions",
    "MUID Bundle Test",
    "muid-bundle-test",
  );
  user.updateMetadata({
    name: { first_name: "MUID", last_name: "Bundle" },
    birthdate: "1990-01-01",
    gender: "Male",
  });
  user.updateSettings({
    system: { isRestricted: false },
    notifications: true,
  });
  return user;
}

describe("MUID v2 compact and bundle serialization", () => {
  it("round-trips the tagged MJKMSG V1 envelope through the MUID V1 compatibility artifact", async () => {
    const identity = await createIdentity();
    const json = identity.toJSON();
    const privateInfo = json.metadata.private.envelope;
    expect(privateInfo).toMatchObject({ format: "mjkmsg-v1" });

    const artifact = identity.toMUID();
    const restored = await MajikUniversalIDMUID.from(artifact.toBytes());
    expect(restored.toJSON().private_info).toEqual(privateInfo);
    expect(restored.toBytes()).toEqual(artifact.toBytes());
  });


  let key: Awaited<ReturnType<typeof getTestKey>>;
  let user: MajikUser;

  beforeAll(async () => {
    [key] = await Promise.all([getTestKey()]);
    user = setupUser();
  }, 120000);

  async function createIdentity(): Promise<MajikUniversalID> {
    return MajikUniversalID.create(user, key, {
      account_id: "muid-bundle-test-account",
      username: "muid-bundle-test",
    });
  }

  it("creates a compact projection without duplicated cryptographic payloads", async () => {
    const identity = await createIdentity();
    const compact = identity.toCompact();

    expect(compact.compact_version).toBe(1);
    expect(compact.identity_version).toBe(2);
    expect(compact).not.toHaveProperty("signing_key");
    expect(compact).not.toHaveProperty("signing_key_set");
    expect(compact).not.toHaveProperty("signature");
    expect(compact.metadata.private).toEqual({ encrypted: true });
    expect(compact.metadata.private).not.toHaveProperty("envelope");
    expect(JSON.stringify(compact)).not.toContain("mlDsaSignature");
  });

  it("round-trips through the MUID artifact and split persistence bundle", async () => {
    const identity = await createIdentity();
    const artifact = identity.toMUID();
    const artifactBytes = identity.toMUIDBytes();
    const parsed = await MajikUniversalIDMUID.from(artifactBytes);
    const document = parsed.toJSON();

    expect(document.id).toBe(identity.id);
    expect(document.signing_key.fingerprint).toBe(identity.signingKey.fingerprint);
    expect(document.signature.signerId).toBe(identity.signingKey.fingerprint);
    expect(document.private_info).toBeDefined();
    expect(artifact.toBytes()).toEqual(artifactBytes);

    const bundle = identity.toBundle();
    expect(bundle.version).toBe(1);
    expect(bundle.compact.id).toBe(identity.id);
    expect(bundle.muid).toBeInstanceOf(Uint8Array);

    const restored = await MajikUniversalID.fromBundle(bundle);
    expect(restored.id).toBe(identity.id);
    expect(restored.hash).toBe(identity.hash);
    expect(restored.identityVersion).toBe(2);
    expect(restored.signingKey.fingerprint).toBe(identity.signingKey.fingerprint);
    expect(restored.isPrivateDecrypted).toBe(false);

    const decrypted = await restored.decryptPrivate(key);
    expect(decrypted.success).toBe(true);
    expect(restored.privateInfo.legal_first_name).toBe("MUID");
  });

  it("rejects compact and binary artifacts that do not belong together", async () => {
    const identity = await createIdentity();
    const bundle = identity.toBundle();

    const changedId = {
      ...bundle,
      compact: { ...bundle.compact, id: "different-identity" },
    };
    await expect(MajikUniversalID.fromBundle(changedId)).rejects.toThrow(
      MajikUniversalIDIntegrityError,
    );

    const changedHash = {
      ...bundle,
      compact: { ...bundle.compact, hash: "0".repeat(128) },
    };
    await expect(MajikUniversalID.fromBundle(changedHash)).rejects.toThrow(
      MajikUniversalIDIntegrityError,
    );

    const corruptMuid = Uint8Array.from(bundle.muid as Uint8Array);
    corruptMuid[0] ^= 0xff;
    await expect(
      MajikUniversalID.fromBundle({ ...bundle, muid: corruptMuid }),
    ).rejects.toThrow();
  });

  it("preserves legacy v1 identity hashes when exporting and restoring a bundle", async () => {
    const current = await createIdentity();
    const legacy = current.toJSON();
    delete (legacy as any).identity_version;
    delete (legacy as any).signing_key_set;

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

    const legacyIdentity = await MajikUniversalID.fromJSON(legacy);
    expect(legacyIdentity.identityVersion).toBe(1);

    const restored = await MajikUniversalID.fromBundle(
      legacyIdentity.toBundle(),
    );
    expect(restored.identityVersion).toBe(1);
    expect(restored.hash).toBe(legacy.hash);
    expect(restored.toJSON().identity_version).toBeUndefined();
  });
});
