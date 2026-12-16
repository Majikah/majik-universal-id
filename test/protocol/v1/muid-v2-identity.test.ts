import { beforeAll, describe, expect, it } from "vitest";
import { MajikKey } from "@majikah/majik-key";
import { MajikUser } from "@thezelijah/majik-user";
import { MajikSignature } from "@majikah/majik-signature";
import { SignatureAlgorithm } from "../../../src/core/enums.js";
import { MajikUniversalID } from "../../../src/protocol/v1/majik-universal-id.js";
import {
  computeIDHash,
  computeMUIDIdentityHashV2,
  computeMUIDPrivateInfoHash,
  objectToBase64,
} from "../../../src/core/utils.js";
import { getTestKey } from "../../helpers/crypto.js";

function makeUser(): MajikUser {
  const user = MajikUser.initialize(
    "muid-v2-test@majikah.solutions",
    "MUID",
    "muid-v2-test-credential",
  );
  user.updateMetadata({
    name: { first_name: "MUID", last_name: "Protocol" },
    birthdate: "1990-01-01",
    gender: "Male",
  });
  user.updateSettings({
    system: { isRestricted: false },
    notifications: true,
  });
  return user;
}

function flipLastEnvelopeByte(encoded: string): string {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) {
    bytes[index] = binary.charCodeAt(index);
  }
  bytes[bytes.length - 1] ^= 0x01;
  let output = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    output += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(bytes.length, offset + 0x8000)),
    );
  }
  return btoa(output);
}

describe("MUID v2 core identity cryptography", () => {
  let key: MajikKey;
  let user: MajikUser;
  let identity: MajikUniversalID;

  beforeAll(async () => {
    key = await getTestKey();
    user = makeUser();
    identity = await MajikUniversalID.create(user, key, {
      account_id: "muid-v2-test-account",
    });
  }, 120000);

  it("creates a v2 identity with a complete namespaced core key set", () => {
    expect(identity.identityVersion).toBe(2);
    expect(identity.signingKeySet?.fingerprint).toBe(key.fingerprint);
    expect(identity.signingKeySet?.keys.map((entry) => entry.id)).toEqual([
      "classic:ed25519",
      "classic:x25519",
      "pq:ml-dsa-87",
      "pq:ml-kem-768",
    ]);
    expect(identity.verifyIdentityAttestation()).toBe(true);

    const serializedAttestation = JSON.parse(
      atob(identity.toJSON().signature.serialized_envelope),
    ) as { version?: number; signerId?: string };
    expect(serializedAttestation.version).toBe(1);
    expect(serializedAttestation.signerId).toBe(key.fingerprint);

    expect(identity.validate().is_valid).toBe(true);
  });

  it("keeps MUID-owned content signatures on the explicit Signature v1 handler", async () => {
    const content = "MUID identity-v2 compatibility signature";
    const signature = await identity.signContent(content, key);

    expect(signature.toJSON().version).toBe(1);
    expect(identity.verifyContent(content, signature).valid).toBe(true);
  });

  it("persists the v2 marker and key set in the transitional full JSON representation", () => {
    const json = identity.toJSON();

    expect(json.identity_version).toBe(2);
    expect(json.signing_key_set).toEqual(identity.signingKeySet);
    expect(json.signing_key.fingerprint).toBe(json.signing_key_set?.fingerprint);
  });

  it("reconstructs and verifies a v2 identity from full JSON", async () => {
    const restored = await MajikUniversalID.fromJSON(identity.toJSON());

    expect(restored.identityVersion).toBe(2);
    expect(restored.hash).toBe(identity.hash);
    expect(restored.verifyIdentityAttestation()).toBe(true);
    expect(restored.isPrivateDecrypted).toBe(false);
  });

  it("detects an encrypted private-envelope substitution", async () => {
    const json = identity.toJSON();
    const envelope = json.metadata.private.envelope!;
    expect("format" in envelope && envelope.format).toBe("mjkmsg-v1");
    if (!("format" in envelope) || envelope.format !== "mjkmsg-v1") {
      throw new Error("New MUID V2 private info must use MJKMSG V1");
    }
    json.metadata.private.envelope = {
      ...envelope,
      bytes: flipLastEnvelopeByte(envelope.bytes),
    };

    await expect(MajikUniversalID.fromJSON(json)).rejects.toThrow(
      /Integrity hash mismatch/,
    );
  });

  it("detects a namespaced public-key substitution", async () => {
    const json = identity.toJSON();
    const keyEntry = json.signing_key_set!.keys.find(
      (entry) => entry.id === "pq:ml-kem-768",
    )!;
    keyEntry.publicKey =
      (keyEntry.publicKey[0] === "A" ? "B" : "A") + keyEntry.publicKey.slice(1);
    // Keep the transitional fixed-key projection consistent so this reaches
    // the v2 hash check instead of failing the projection cross-check first.
    json.signing_key.ml_kem_public_key = keyEntry.publicKey;

    await expect(MajikUniversalID.fromJSON(json)).rejects.toThrow(
      /malformed or exceeds supported limits|Integrity hash mismatch/,
    );
  });

  it("detects an identity-attestation substitution even when the hash is unchanged", async () => {
    const json = identity.toJSON();
    const encoded = json.signature.serialized_envelope;
    json.signature.serialized_envelope =
      (encoded[0] === "A" ? "B" : "A") + encoded.slice(1);

    await expect(MajikUniversalID.fromJSON(json)).rejects.toThrow(
      /attestation verification failed|Failed to parse/,
    );
  });

  it("computes the same identity hash regardless of key-entry order", () => {
    const json = identity.toJSON();
    const keySet = json.signing_key_set!;
    const reversed = {
      ...keySet,
      keys: [...keySet.keys].reverse(),
    };

    const forwardHash = computeMUIDIdentityHashV2(
      json.id,
      json.user_id,
      json.timestamp,
      keySet,
      json.metadata.private.envelope,
    );
    const reversedHash = computeMUIDIdentityHashV2(
      json.id,
      json.user_id,
      json.timestamp,
      reversed,
      json.metadata.private.envelope,
    );

    expect(forwardHash).toBe(reversedHash);
  });

  it("binds the private-info digest to the exact encrypted envelope", () => {
    const envelope = identity.toJSON().metadata.private.envelope!;
    if (!("format" in envelope) || envelope.format !== "mjkmsg-v1") {
      throw new Error("New MUID V2 private info must use MJKMSG V1");
    }
    const original = computeMUIDPrivateInfoHash(envelope);
    const changed = computeMUIDPrivateInfoHash({
      ...envelope,
      bytes: flipLastEnvelopeByte(envelope.bytes),
    });

    expect(original).not.toBe(changed);
    expect(computeMUIDPrivateInfoHash(undefined)).not.toBe(original);
  });

  it("preserves legacy v1 hash verification and deserialization", async () => {
    const json = identity.toJSON();
    delete json.identity_version;
    delete json.signing_key_set;

    json.hash = computeIDHash(json.id, json.user_id, json.timestamp, {
      x25519_public_key: json.signing_key.x25519_public_key,
      ed_public_key: json.signing_key.ed_public_key,
      ml_kem_public_key: json.signing_key.ml_kem_public_key,
      ml_dsa_public_key: json.signing_key.ml_dsa_public_key,
    });

    const canonicalPayload = JSON.stringify({
      id: json.id,
      user_id: json.user_id,
      timestamp: json.timestamp,
      hash: json.hash,
    });
    const signature = await MajikSignature.v1.sign(canonicalPayload, key, {
      contentType: "application/majikid",
      timestamp: json.timestamp,
    });
    const signatureJSON = signature.toJSON();

    json.signature = {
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

    const restored = await MajikUniversalID.fromJSON(json);
    expect(restored.identityVersion).toBe(1);
    expect(restored.hash).toBe(json.hash);
    expect(restored.toJSON().identity_version).toBeUndefined();
  });
});
