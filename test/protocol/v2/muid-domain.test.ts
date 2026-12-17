import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikSignature } from "@majikah/majik-signature";
import { MajikUser } from "@thezelijah/majik-user";
import { MajikUniversalID, MajikUniversalIDV1 } from "../../../src/index";
import { SignatureAlgorithm } from "../../../src/core/enums.js";
import type { MajikUniversalIDBundle } from "../../../src/core/types.js";
import { computeIDHash, objectToBase64 } from "../../../src/core/utils.js";
import { MajikUniversalIDMUIDV2 } from "../../../src/protocol/v2/majik-universal-id-muid";
import { getTestKey } from "../../helpers/crypto";

type SampleBundleRow = {
  id: string;
  user_id: string;
  account_id: string;
  public_key: string;
  user_ref: string;
  metadata: string;
  settings: string;
  timestamp: string;
  last_update: string;
  hash: string;
  username: string | null;
  compact_version: 1;
  identity_version: 1;
  signing_key_metadata: string;
};

const sampleBundleRows = JSON.parse(
  readFileSync(
    new URL("../v1/fixtures/bundle/sample-muid-metadata.json", import.meta.url),
    "utf8",
  ),
) as SampleBundleRow[];

function parseFixtureColumn<T>(value: string, column: string): T {
  try {
    return JSON.parse(value) as T;
  } catch (error) {
    throw new TypeError("Invalid JSON in sample MUID fixture column: " + column, {
      cause: error,
    });
  }
}

function makeSampleLegacyBundle(): MajikUniversalIDBundle {
  if (sampleBundleRows.length !== 1) {
    throw new Error("Expected exactly one sample legacy MUID metadata row");
  }
  const row = sampleBundleRows[0];
  const compact: MajikUniversalIDBundle["compact"] = {
    compact_version: row.compact_version,
    identity_version: row.identity_version,
    id: row.id,
    user_id: row.user_id,
    username: row.username,
    account_id: row.account_id,
    public_key: row.public_key as MajikUniversalIDBundle["compact"]["public_key"],
    user_ref: parseFixtureColumn<MajikUniversalIDBundle["compact"]["user_ref"]>(
      row.user_ref,
      "user_ref",
    ),
    metadata: parseFixtureColumn<MajikUniversalIDBundle["compact"]["metadata"]>(
      row.metadata,
      "metadata",
    ),
    settings: parseFixtureColumn<MajikUniversalIDBundle["compact"]["settings"]>(
      row.settings,
      "settings",
    ),
    timestamp: row.timestamp,
    last_update: row.last_update,
    hash: row.hash as MajikUniversalIDBundle["compact"]["hash"],
    signing_key_metadata: parseFixtureColumn<
      MajikUniversalIDBundle["compact"]["signing_key_metadata"]
    >(row.signing_key_metadata, "signing_key_metadata"),
  };
  return {
    version: 1,
    compact,
    muid: new Uint8Array(
      readFileSync(
        new URL("../v1/fixtures/bundle/sample-muid.muid", import.meta.url),
      ),
    ),
  };
}

async function createHistoricalV1Identity(
  key: Awaited<ReturnType<typeof getTestKey>>,
) {
  const current = await MajikUniversalIDV1.create(makeUser(), key, {
    account_id: "muid-v1-migration-test-account",
  });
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
  return MajikUniversalIDV1.fromJSON(legacy);
}

function makeUser(): MajikUser {
  const user = MajikUser.initialize(
    "muid-v2-domain-test@majikah.solutions",
    "MUID",
    "muid-v2-domain-test-credential",
  );
  user.updateMetadata({
    name: { first_name: "MUID", last_name: "Domain" },
    birthdate: "1990-01-01",
    gender: "Male",
  });
  user.updateSettings({
    system: { isRestricted: false },
    notifications: true,
  });
  return user;
}

describe("MajikUniversalID V2 domain integration", () => {
  it("uses the explicit Hybrid Standard Signature V2 profile", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-signature-profile-test",
      signatureProfile: "hybrid-standard",
    });
    expect(
      identity.protocolArtifact?.toJSON().signature.signatures.map((entry) => entry.alg),
    ).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);
  }, 120000);

  it("requires explicit algorithms for the custom Signature V2 profile", async () => {
    const key = await getTestKey();
    await expect(
      MajikUniversalID.create(makeUser(), key, {
        account_id: "muid-v2-custom-profile-test",
        signatureProfile: "custom",
      }),
    ).rejects.toThrow(/custom signature profile requires signatureAlgorithms/);
  }, 120000);


  it("parses the checked-in legacy V1 database metadata and binary bundle", async () => {
    const bundle = makeSampleLegacyBundle();
    const identity = await MajikUniversalID.fromBundle(bundle);

    expect(identity.id).toBe(bundle.compact.id);
    expect(identity.protocolVersion).toBe(1);
    expect(identity.identityVersion).toBe(1);
    expect(identity.timestamp).toBe("2026-06-23T11:52:56.292Z");
    expect(identity.verifyIdentityAttestation()).toBe(false);
    expect(identity.toBundle().version).toBe(1);

    await expect(
      MajikUniversalID.fromBundle(bundle, { migrateToV2: true }),
    ).rejects.toThrow(/requires options\.key with the matching unlocked MajikKey/);
  });

  it("migrates a historical V1 bundle into a verified V2 artifact when its bound key is supplied", async () => {
    const key = await getTestKey();
    const legacy = await createHistoricalV1Identity(key);
    const originalHash = legacy.hash;

    expect(legacy.identityVersion).toBe(1);
    const migrated = await MajikUniversalID.fromBundle(legacy.toBundle(), {
      key,
      migrateToV2: true,
    });

    expect(migrated.protocolVersion).toBe(2);
    expect(migrated.identityVersion).toBe(2);
    expect(migrated.hash).not.toBe(originalHash);
    expect(migrated.protocolArtifact?.toJSON().version).toBe(2);
    expect(migrated.verifyIdentityAttestation()).toBe(true);
    expect(migrated.validate().is_valid).toBe(true);
    expect(migrated.toBundle().version).toBe(2);

    const restored = await MajikUniversalID.fromBundle(migrated.toBundle());
    expect(restored.protocolVersion).toBe(2);
    expect(restored.verifyIdentityAttestation()).toBe(true);
  }, 120000);

  it("rejects migration with a different signer's key", async () => {
    const key = await getTestKey();
    const wrongKey = await getTestKey();
    const legacy = await createHistoricalV1Identity(key);

    await expect(
      MajikUniversalID.fromBundle(legacy.toBundle(), {
        key: wrongKey,
        migrateToV2: true,
      }),
    ).rejects.toThrow(/does not match the identity's signer fingerprint/);
  }, 120000);


  it("rejects a V2 compact projection that substitutes any transcript-bound identity claim", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-compact-tamper-account",
      username: "muid-v2-compact-tamper",
    });
    const bundle = identity.toBundle();
    if (bundle.version !== 2) {
      throw new Error("Expected the V2 identity factory to produce a V2 bundle");
    }

    const substitutions: Array<[string, string]> = [
      ["id", "substituted-identity"],
      ["user_id", "substituted-user"],
      ["account_id", "substituted-account"],
      ["username", "substituted-username"],
      ["timestamp", "2026-12-14T08:00:00.000Z"],
    ];

    for (const [field, value] of substitutions) {
      const compact = {
        ...bundle.compact,
        [field]: value,
      };
      await expect(
        MajikUniversalID.fromBundle({
          ...bundle,
          compact: compact as typeof bundle.compact,
        }),
      ).rejects.toThrow(/identity claims do not match the compact projection/i);
    }
  }, 120000);

  it("rejects accessor-backed bundle fields without executing their getters", async () => {
    const bundle = {} as Record<string, unknown>;
    Object.defineProperty(bundle, "version", {
      enumerable: true,
      get() {
        throw new Error("bundle getter must never execute");
      },
    });

    await expect(MajikUniversalID.fromBundle(bundle as never)).rejects.toThrow(
      /enumerable data properties/i,
    );
  });

  it("supports explicit V1 JSON migration and keeps failed instance migration atomic", async () => {
    const key = await getTestKey();
    const wrongKey = await getTestKey();
    const legacy = await createHistoricalV1Identity(key);
    const loaded = await MajikUniversalID.fromJSON(legacy.toJSON());
    const originalHash = loaded.hash;
    const originalBundle = loaded.toBundle();

    await expect(loaded.migrateToV2(wrongKey)).rejects.toThrow(
      /does not match the identity's signer fingerprint/i,
    );
    expect(loaded.protocolVersion).toBe(1);
    expect(loaded.hash).toBe(originalHash);
    expect(loaded.toBundle().version).toBe(originalBundle.version);
    expect(loaded.toBundle().muid).toEqual(originalBundle.muid);

    await loaded.migrateToV2(key);
    expect(loaded.protocolVersion).toBe(2);
    expect(loaded.verifyIdentityAttestation()).toBe(true);
    await loaded.migrateToV2(key);
    expect(loaded.protocolVersion).toBe(2);

    const migratedDuringLoad = await MajikUniversalID.fromJSON(
      legacy.toJSON(),
      { key, migrateToV2: true },
    );
    expect(migratedDuringLoad.protocolVersion).toBe(2);
    expect(migratedDuringLoad.verifyIdentityAttestation()).toBe(true);
  }, 120000);

  it("creates V2 identities by default and persists the V2 artifact as authoritative", async () => {
    const key = await getTestKey();
    const user = makeUser();
    const identity = await MajikUniversalID.create(user, key, {
      account_id: "muid-v2-domain-account",
    });

    expect(identity.protocolVersion).toBe(2);
    expect(identity.identityVersion).toBe(2);
    expect(identity.verifyIdentityAttestation()).toBe(true);
    expect(identity.validate().is_valid).toBe(true);

    const json = identity.toJSON();
    expect((json as { protocol_version?: number }).protocol_version).toBe(2);
    expect((json as { muid_v2?: string }).muid_v2).toBeTruthy();
    expect(json.metadata.private).toEqual({ encrypted: true });
    expect((json as { signing_key_set?: unknown }).signing_key_set).toBeUndefined();

    const artifact = await MajikUniversalIDMUIDV2.from(
      identity.toMUIDBytes(),
    );
    expect(artifact.toJSON().version).toBe(2);
    expect(artifact.toJSON().accountId).toBe("muid-v2-domain-account");
    expect(artifact.toJSON().userId).toBe(user.id);
    expect(artifact.toJSON().privateInfo).toBeTruthy();
    expect((await artifact.verifyIdentityAttestation()).valid).toBe(true);
  }, 120000);

  it("round-trips full JSON and verifies the independent V2 attestation", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-json-account",
    });

    const restored = await MajikUniversalID.fromJSON(identity.toJSON());
    expect(restored.protocolVersion).toBe(2);
    expect(restored.id).toBe(identity.id);
    expect(restored.hash).toBe(identity.hash);
    expect(restored.verifyIdentityAttestation()).toBe(true);
    expect(restored.validate().is_valid).toBe(true);
    expect(restored.isPrivateDecrypted).toBe(false);
  }, 120000);

  it("round-trips the split V2 compact projection and binary artifact", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-bundle-account",
    });
    const bundle = identity.toBundle();

    expect(bundle.version).toBe(2);
    expect(bundle.compact.protocol_version).toBe(2);
    expect(bundle.compact.metadata.private).toEqual({ encrypted: true });
    expect(bundle.compact.compatibility_signature_v1).toBeTruthy();

    const restored = await MajikUniversalID.fromBundle(bundle);
    expect(restored.protocolVersion).toBe(2);
    expect(restored.id).toBe(identity.id);
    expect(restored.verifyIdentityAttestation()).toBe(true);
    expect(restored.validate().is_valid).toBe(true);
    expect(restored.toBundle().version).toBe(2);
  }, 120000);

  it("uses V2 Signature records for new content signatures and verifies registered keys", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-signing-account",
    });
    const content = "MUID protocol V2 domain signing";
    const signature = await identity.signContent(content, key);

    expect(signature.toJSON().version).toBe(2);
    const verification = await identity.verifyContent(content, signature as never);
    expect(verification.valid).toBe(true);
    expect(verification.signer_registered).toBe(true);
  }, 120000);

  it("uses the configured V2 signing and hash algorithms for the identity and default content signing", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-agile-account",
      signatureAlgorithms: [KeyId.ED25519],
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });

    const identityRecord = identity.protocolArtifact!.toJSON().signature;
    expect(identityRecord.signatures.map((entry) => entry.alg)).toEqual([KeyId.ED25519]);
    expect(identityRecord.contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);

    const signature = await identity.signContent("MUID V2 agile content", key);
    expect(signature.toJSON().version).toBe(2);
    expect(signature.toJSON().signatures.map((entry) => entry.alg)).toEqual([KeyId.ED25519]);
    expect((await identity.verifyContent("MUID V2 agile content", signature as never)).valid).toBe(true);
  }, 120000);

  it("signs and verifies files against the identity's V2 signer profile", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-file-account",
    });
    const file = new Blob(["MUID V2 file-signing integration"], {
      type: "text/plain",
    });
    const signed = await identity.signFile(file, key, {
      mimeType: "text/plain",
      forceFallback: true,
    });
    const verification = await identity.verifyFile(signed.blob, {
      mimeType: "text/plain",
      forceFallback: true,
    });
    expect(verification.valid).toBe(true);
  }, 120000);

  it("re-signs username changes before committing the V2 identity", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-mutation-account",
    });
    const originalAttestation = identity.protocolArtifact!.toJSON().signature.contentHash.hash;

    await identity.updateUsername("muid-v2-user", key);

    expect(identity.username).toBe("muid-v2-user");
    expect(identity.protocolArtifact!.toJSON().username).toBe("muid-v2-user");
    expect(identity.protocolArtifact!.toJSON().signature.contentHash.hash).not.toBe(originalAttestation);
    expect(identity.verifyIdentityAttestation()).toBe(true);
    expect(identity.validate().is_valid).toBe(true);

    await identity.clearUsername(key);
    expect(identity.username).toBeNull();
    expect(identity.verifyIdentityAttestation()).toBe(true);
  }, 120000);

  it("loads historical V1 JSON and bundles through the V2-default root facade", async () => {
    const key = await getTestKey();
    const user = makeUser();
    const legacy = await MajikUniversalIDV1.create(user, key, {
      account_id: "muid-v1-compat-account",
    });

    const restoredJSON = await MajikUniversalID.fromJSON(legacy.toJSON());
    expect(restoredJSON.protocolVersion).toBe(1);
    expect(restoredJSON.id).toBe(legacy.id);

    const restoredBundle = await MajikUniversalID.fromBundle(legacy.toBundle());
    expect(restoredBundle.protocolVersion).toBe(1);
    expect(restoredBundle.id).toBe(legacy.id);
    expect(restoredBundle.toBundle().version).toBe(1);
  }, 120000);

  it("rejects a V2 full-JSON envelope that is not stored in the binary artifact", async () => {
    const key = await getTestKey();
    const identity = await MajikUniversalID.create(makeUser(), key, {
      account_id: "muid-v2-json-envelope-account",
    });
    const json = identity.toJSON() as Record<string, any>;
    json.metadata.private.envelope = { version: 3 };

    await expect(MajikUniversalID.fromJSON(json as never)).rejects.toThrow(
      /metadata.private to encrypted: true/,
    );
  }, 120000);

  it("exposes the attested V2 key registry and carries it into rotation history", async () => {
    const user = makeUser();
    const originalKey = await getTestKey();
    const replacementKey = await getTestKey();
    const identity = await MajikUniversalID.create(user, originalKey, {
      account_id: "muid-v2-public-key-history-account",
    });

    const initialRegistry = identity.protocolArtifact!.toJSON().signingKey;
    expect(identity.toPublicView().signing_key_set).toEqual(initialRegistry);

    const rotation = await identity.rotateKey(user, replacementKey, {
      reason: "voluntary",
    });
    const rotatedRegistry = identity.protocolArtifact!.toJSON().signingKey;

    expect(rotation.newGeneration.signing_key_set).toEqual(rotatedRegistry);
    expect(identity.toPublicView().signing_key_set).toEqual(rotatedRegistry);
    expect(rotation.newGeneration.signing_key_set?.fingerprint).toBe(
      rotation.newGeneration.fingerprint,
    );
    expect(rotation.newGeneration.signing_key_set?.keys).toEqual(
      expect.arrayContaining(rotatedRegistry.keys),
    );
  }, 120000);
});
