import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";
import { MajikUser } from "@thezelijah/majik-user";
import { MajikUniversalID } from "../../../src/protocol/v1/majik-universal-id.js";
import { MajikUniversalIDMUID } from "../../../src/protocol/v1/majik-universal-id-muid.js";
import { SignatureAlgorithm } from "../../../src/core/enums.js";
import type { MajikUniversalIDJSON } from "../../../src/core/types.js";
import { computeIDHash, objectToBase64 } from "../../../src/core/utils.js";

const TEST_PASSPHRASE = "muid-legacy-migration-test-passphrase";

type LegacyDatabaseRow = Record<string, unknown> & {
  id: string;
  user_id: string;
  account_id: string;
  public_key: string;
  signing_key: string;
  user_ref: string;
  metadata: string;
  signature: MajikUniversalIDJSON["signature"];
  settings: string;
  timestamp: string;
  last_update: string;
  hash: string;
  username?: string | null;
};

const fixtureRows = JSON.parse(
  readFileSync(new URL("./fixtures/legacy-muid.json", import.meta.url), "utf8"),
) as LegacyDatabaseRow[];

function parseJSONColumn<T>(value: unknown, field: string): T {
  if (typeof value !== "string") {
    throw new TypeError("Expected the legacy database column " + field + " to contain JSON text.");
  }

  try {
    return JSON.parse(value) as T;
  } catch (error) {
    throw new TypeError("Legacy database column " + field + " contains malformed JSON.", {
      cause: error,
    });
  }
}

/**
 * Adapt the exact historical database row to the SDK's canonical object form.
 *
 * The fixture intentionally retains its original database representation:
 * nested JSON columns are strings and the row includes database-only fields.
 * fromJSON() accepts the canonical SDK object, so this adapter only parses
 * those JSON columns and selects the fields owned by MajikUniversalID.
 */
function getLegacyFixtureRecord(): MajikUniversalIDJSON {
  if (!Array.isArray(fixtureRows) || fixtureRows.length !== 1) {
    throw new Error("Expected exactly one historical MUID database row in the fixture.");
  }

  const row = fixtureRows[0];
  return {
    id: row.id,
    user_id: row.user_id,
    account_id: row.account_id,
    username: row.username ?? null,
    public_key: row.public_key as MajikUniversalIDJSON["public_key"],
    signing_key: parseJSONColumn<MajikUniversalIDJSON["signing_key"]>(
      row.signing_key,
      "signing_key",
    ),
    user_ref: parseJSONColumn<MajikUniversalIDJSON["user_ref"]>(
      row.user_ref,
      "user_ref",
    ),
    metadata: parseJSONColumn<MajikUniversalIDJSON["metadata"]>(
      row.metadata,
      "metadata",
    ),
    signature: row.signature,
    settings: parseJSONColumn<MajikUniversalIDJSON["settings"]>(
      row.settings,
      "settings",
    ),
    timestamp: row.timestamp,
    last_update: row.last_update,
    hash: row.hash as MajikUniversalIDJSON["hash"],
  };
}

function createTestUser(): MajikUser {
  const user = MajikUser.initialize(
    "muid-legacy-migration-test@majikah.solutions",
    "MUID Legacy Migration",
    "muid-legacy-migration-test-credential",
  );
  user.updateMetadata({
    name: { first_name: "MUID", last_name: "Legacy Migration" },
    birthdate: "1990-01-01",
    gender: "Male",
  });
  user.updateSettings({
    system: { isRestricted: false },
    notifications: true,
  });
  return user;
}

async function createLegacyIdentityWithAvailableKey(key: MajikKey) {
  const current = await MajikUniversalID.create(
    createTestUser(),
    key,
    { account_id: "muid-legacy-migration-test" },
  );

  const legacy = current.toJSON();
  delete legacy.identity_version;
  delete legacy.signing_key_set;

  legacy.hash = computeIDHash(
    legacy.id,
    legacy.user_id,
    legacy.timestamp,
    {
      x25519_public_key: legacy.signing_key.x25519_public_key,
      ed_public_key: legacy.signing_key.ed_public_key,
      ml_kem_public_key: legacy.signing_key.ml_kem_public_key,
      ml_dsa_public_key: legacy.signing_key.ml_dsa_public_key,
    },
  );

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

  return MajikUniversalID.fromJSON(legacy);
}

describe("legacy MUID fixture compatibility", () => {
  it("parses the exact legacy database export through the canonical JSON API", async () => {
    const record = getLegacyFixtureRecord();
    const identity = await MajikUniversalID.fromJSON(record);

    expect(identity.id).toBe(record.id);
    expect(identity.userId).toBe(record.user_id);
    expect(identity.identityVersion).toBe(1);
    expect(identity.hash).toBe(record.hash);
    expect(identity.timestamp).toBe("2026-06-23T11:52:56.292Z");
    expect(identity.signingKeySet).toBeUndefined();
    expect(identity.verifyIdentityAttestation()).toBe(false);
    expect(identity.isPrivateDecrypted).toBe(false);

    const serialized = identity.toJSON();
    expect(serialized.identity_version).toBeUndefined();
    expect(serialized.signing_key_set).toBeUndefined();
    expect(serialized.signing_key).toEqual(record.signing_key);

    const fromJSONString = await MajikUniversalID.fromJSON(
      JSON.stringify(serialized),
    );
    expect(fromJSONString.identityVersion).toBe(1);
    expect(fromJSONString.hash).toBe(identity.hash);
  });

  it("completes legacy key inspection, MUID conversion, and bundle round-tripping", async () => {
    const identity = await MajikUniversalID.fromJSON(getLegacyFixtureRecord());
    const expectedNamespaces = [
      KeyId.ED25519,
      KeyId.X25519,
      KeyId.ML_KEM_768,
      KeyId.ML_DSA_87,
    ].sort();

    const publicKeys = identity.getPublicKeys();
    expect(publicKeys.map((entry) => entry.id).sort()).toEqual(expectedNamespaces);

    for (const entry of publicKeys) {
      expect(identity.getPublicKey(entry.id)).toEqual(entry.publicKey);
    }

    const detachedKey = identity.getPublicKey(KeyId.X25519)!;
    detachedKey[0] ^= 0xff;
    expect(identity.getPublicKey(KeyId.X25519)).not.toEqual(detachedKey);

    const fullJSON = identity.toJSON();
    const base64 = identity.toBase64();
    expect(identity.toString()).toBe(base64);

    const fromBase64 = await MajikUniversalID.fromBase64(base64);
    expect(fromBase64.identityVersion).toBe(1);
    expect(fromBase64.hash).toBe(identity.hash);
    expect(fromBase64.toJSON()).toEqual(fullJSON);

    const artifact = identity.toMUID();
    const artifactBytes = identity.toMUIDBytes();
    expect(artifact.toBytes()).toEqual(artifactBytes);
    expect(await MajikUniversalIDMUID.isMUID(artifactBytes)).toBe(true);
    expect(await MajikUniversalIDMUID.getVersion(artifactBytes)).toBe(1);

    const parsedArtifact = await MajikUniversalIDMUID.from(artifactBytes);
    expect(parsedArtifact.toJSON().id).toBe(identity.id);
    expect(parsedArtifact.toJSON().signing_key.fingerprint).toBe(
      identity.signingKey.fingerprint,
    );
    expect(parsedArtifact.toJSON().private_info).toBeDefined();
    expect(parsedArtifact.toBytes()).toEqual(artifactBytes);
    expect(parsedArtifact.toCBOR()).toBeInstanceOf(Uint8Array);

    const fromBlob = await MajikUniversalIDMUID.from(artifact.toBlob());
    expect(fromBlob.toJSON()).toEqual(parsedArtifact.toJSON());

    const artifactKeys = parsedArtifact.getPublicKeys();
    expect(artifactKeys.map((entry) => entry.id).sort()).toEqual(
      expectedNamespaces,
    );
    expect(parsedArtifact.getPublicKey(KeyId.X25519)).toEqual(
      identity.getPublicKey(KeyId.X25519),
    );

    const staticArtifactKeys = await MajikUniversalIDMUID.getPublicKeys(
      artifactBytes,
    );
    const staticIdentityKeys = await MajikUniversalID.getPublicKeys(
      artifactBytes,
    );
    expect(staticArtifactKeys.map((entry) => entry.id).sort()).toEqual(
      expectedNamespaces,
    );
    expect(staticIdentityKeys).toEqual(staticArtifactKeys);
    expect(
      await MajikUniversalIDMUID.getPublicKey(artifactBytes, KeyId.ML_DSA_87),
    ).toEqual(identity.getPublicKey(KeyId.ML_DSA_87));
    expect(
      await MajikUniversalID.getPublicKey(artifactBytes, KeyId.ML_KEM_768),
    ).toEqual(identity.getPublicKey(KeyId.ML_KEM_768));

    const bundle = identity.toBundle();
    expect(bundle.version).toBe(1);
    expect(bundle.compact.identity_version).toBe(1);
    expect(bundle.compact.id).toBe(identity.id);
    expect(bundle.compact.metadata.private).toEqual({ encrypted: true });
    expect(bundle.compact).not.toHaveProperty("signing_key");
    expect(bundle.compact).not.toHaveProperty("signing_key_set");
    expect(bundle.compact).not.toHaveProperty("signature");
    expect(bundle.muid).toBeInstanceOf(Uint8Array);

    const restored = await MajikUniversalID.fromBundle(bundle);
    expect(restored.id).toBe(identity.id);
    expect(restored.identityVersion).toBe(1);
    expect(restored.hash).toBe(identity.hash);
    expect(restored.signingKey.fingerprint).toBe(identity.signingKey.fingerprint);
    expect(restored.isPrivateDecrypted).toBe(false);
    expect(restored.toJSON()).toEqual(fullJSON);

    const restoredBundle = restored.toBundle();
    expect(restoredBundle.compact).toEqual(bundle.compact);
    expect(restoredBundle.muid).toEqual(bundle.muid);
  });

  it("rejects a different MajikKey from mutating the historical fixture", async () => {
    const identity = await MajikUniversalID.fromJSON(getLegacyFixtureRecord());
    const unrelatedKey = await MajikKey.create(
      await MajikKey.generateMnemonic(),
      TEST_PASSPHRASE,
      "Unrelated MUID fixture test key",
    );
    const originalHash = identity.hash;
    const originalVersion = identity.identityVersion;
    const originalKeys = identity.getPublicKeys();

    await expect(
      identity.addPublicKey(
        KeyId.ML_KEM_512,
        unrelatedKey,
        new Uint8Array(800).fill(0x31),
      ),
    ).rejects.toThrow();

    expect(identity.hash).toBe(originalHash);
    expect(identity.identityVersion).toBe(originalVersion);
    expect(identity.getPublicKeys()).toEqual(originalKeys);
  });
});

describe("legacy v1 key-set upgrade", () => {
  it("upgrades a legacy identity on add and supports the complete add/update/remove cycle", async () => {
    const mnemonic = await MajikKey.generateMnemonic();
    const key = await MajikKey.create(
      mnemonic,
      TEST_PASSPHRASE,
      "MUID legacy migration signing key",
    );
    const identity = await createLegacyIdentityWithAvailableKey(key);

    expect(identity.identityVersion).toBe(1);
    expect(identity.signingKeySet).toBeUndefined();
    expect(identity.verifyIdentityAttestation()).toBe(false);

    await key.addKeys([KeyId.ML_KEM_512], mnemonic, TEST_PASSPHRASE);
    const optionalPublicKey = key.getPublicKey(KeyId.ML_KEM_512);
    const legacyHash = identity.hash;

    await expect(
      identity.addPublicKey(KeyId.ML_KEM_512, key, optionalPublicKey),
    ).resolves.toBe(identity);

    expect(identity.identityVersion).toBe(2);
    expect(identity.hash).not.toBe(legacyHash);
    expect(identity.signingKeySet?.keysVersion).toBe(2);
    expect(identity.getPublicKey(KeyId.ML_KEM_512)).toEqual(optionalPublicKey);
    expect(identity.verifyIdentityAttestation()).toBe(true);

    const addedBundle = identity.toBundle();
    const restoredAfterAdd = await MajikUniversalID.fromBundle(addedBundle);
    expect(restoredAfterAdd.identityVersion).toBe(2);
    expect(restoredAfterAdd.getPublicKey(KeyId.ML_KEM_512)).toEqual(
      optionalPublicKey,
    );
    expect(restoredAfterAdd.verifyIdentityAttestation()).toBe(true);

    const replacementPublicKey = new Uint8Array(800).fill(0x5a);
    const hashBeforeUpdate = identity.hash;
    await expect(
      identity.updatePublicKey(
        KeyId.ML_KEM_512,
        key,
        replacementPublicKey,
      ),
    ).resolves.toBe(identity);

    expect(identity.hash).not.toBe(hashBeforeUpdate);
    expect(identity.signingKeySet?.keysVersion).toBe(3);
    expect(identity.getPublicKey(KeyId.ML_KEM_512)).toEqual(
      replacementPublicKey,
    );
    expect(identity.verifyIdentityAttestation()).toBe(true);

    const hashBeforeRemove = identity.hash;
    await expect(
      identity.removePublicKey(KeyId.ML_KEM_512, key),
    ).resolves.toBe(identity);

    expect(identity.hash).not.toBe(hashBeforeRemove);
    expect(identity.signingKeySet?.keysVersion).toBe(4);
    expect(identity.getPublicKey(KeyId.ML_KEM_512)).toBeUndefined();
    expect(identity.getPublicKeys()).toHaveLength(4);
    expect(identity.verifyIdentityAttestation()).toBe(true);

    const finalBundle = identity.toBundle();
    const finalRestored = await MajikUniversalID.fromBundle(finalBundle);
    expect(finalRestored.identityVersion).toBe(2);
    expect(finalRestored.signingKeySet?.keysVersion).toBe(4);
    expect(finalRestored.verifyIdentityAttestation()).toBe(true);
    expect(finalRestored.getPublicKeys()).toHaveLength(4);
  }, 120000);
});
