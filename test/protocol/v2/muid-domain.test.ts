import { describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import { MajikUser } from "@thezelijah/majik-user";
import { MajikUniversalID, MajikUniversalIDV1 } from "../../../src/index";
import { HASH_ALGORITHM_ID } from "@majikah/majik-signature";
import { MajikUniversalIDMUIDV2 } from "../../../src/protocol/v2/majik-universal-id-muid";
import { getTestKey } from "../../helpers/crypto";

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
});
