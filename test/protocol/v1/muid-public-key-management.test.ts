import { describe, expect, it } from "vitest";
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikUser } from "@thezelijah/majik-user";
import { MajikUniversalID } from "../../../src/protocol/v1/majik-universal-id.js";
import { MajikUniversalIDMUID } from "../../../src/protocol/v1/majik-universal-id-muid.js";
import { MajikUniversalIDKeyError } from "../../../src/core/errors.js";
import { bytesToBase64 } from "../../../src/core/utils.js";

const TEST_PASSPHRASE = "muid-public-key-test-passphrase";

function createUser(): MajikUser {
  const user = MajikUser.initialize(
    "muid-public-key-test@majikah.solutions",
    "MUID Test",
    "muid-public-key-test-secret",
  );
  user.updateMetadata({
    name: { first_name: "MUID", last_name: "Test" },
    birthdate: "1990-01-01",
    gender: "Male",
  });
  user.updateSettings({
    system: { isRestricted: false },
    notifications: true,
  });
  return user;
}

describe("MajikUniversalID public-key management", () => {
  it("adds, updates and removes optional public keys with a current-key attestation", async () => {
    const mnemonic = await MajikKey.generateMnemonic();
    const key = await MajikKey.create(
      mnemonic,
      TEST_PASSPHRASE,
      "MUID public-key management test",
    );
    const identity = await MajikUniversalID.create(
      createUser(),
      key,
      { account_id: "muid-public-key-management-test", username: "muidtest" },
    );

    const initialHash = identity.hash;
    const initialKeysVersion = identity.signingKeySet!.keysVersion;
    await key.addKeys([KeyId.ML_KEM_512], mnemonic, TEST_PASSPHRASE);
    const firstPublicKey = key.getPublicKey(KeyId.ML_KEM_512);

    await expect(
      identity.addPublicKey(KeyId.ML_KEM_512, key, firstPublicKey),
    ).resolves.toBe(identity);
    expect(identity.hash).not.toBe(initialHash);
    expect(identity.signingKeySet!.keysVersion).toBe(initialKeysVersion + 1);
    expect(identity.getPublicKey(KeyId.ML_KEM_512)).toEqual(firstPublicKey);
    expect(identity.verifyIdentityAttestation()).toBe(true);

    await expect(
      identity.addPublicKey(KeyId.ML_KEM_512, key, firstPublicKey),
    ).rejects.toThrow(/already exists/);
    expect(identity.signingKeySet!.keysVersion).toBe(initialKeysVersion + 1);

    const replacementPublicKey = new Uint8Array(800).fill(0x42);
    const beforeUpdateHash = identity.hash;
    await expect(
      identity.updatePublicKey(KeyId.ML_KEM_512, key, replacementPublicKey),
    ).resolves.toBe(identity);
    expect(identity.hash).not.toBe(beforeUpdateHash);
    expect(identity.getPublicKey(KeyId.ML_KEM_512)).toEqual(replacementPublicKey);
    expect(identity.verifyIdentityAttestation()).toBe(true);

    const beforeRemoveHash = identity.hash;
    await expect(
      identity.removePublicKey(KeyId.ML_KEM_512, key),
    ).resolves.toBe(identity);
    expect(identity.hash).not.toBe(beforeRemoveHash);
    expect(identity.getPublicKey(KeyId.ML_KEM_512)).toBeUndefined();
    expect(identity.verifyIdentityAttestation()).toBe(true);

    await expect(
      identity.removePublicKey(KeyId.ML_KEM_512, key),
    ).rejects.toThrow(/not present/);

    const bundle = identity.toBundle();
    const restored = await MajikUniversalID.fromBundle(bundle);
    expect(restored.verifyIdentityAttestation()).toBe(true);
    expect(restored.getPublicKeys()).toHaveLength(4);


    const domainExtractedKeys = await MajikUniversalID.getPublicKeys(bundle.muid);
    expect(domainExtractedKeys.map((entry) => entry.id)).toEqual(
      expect.arrayContaining([KeyId.X25519, KeyId.ED25519]),
    );
    expect(
      await MajikUniversalID.getPublicKey(bundle.muid, KeyId.ML_DSA_87),
    ).toEqual(identity.getPublicKey(KeyId.ML_DSA_87));
    const extractedKeys = await MajikUniversalIDMUID.getPublicKeys(bundle.muid);
    expect(extractedKeys.map((entry) => entry.id)).toEqual(
      expect.arrayContaining([
        KeyId.X25519,
        KeyId.ED25519,
        KeyId.ML_KEM_768,
        KeyId.ML_DSA_87,
      ]),
    );
    expect(
      await MajikUniversalIDMUID.getPublicKey(bundle.muid, KeyId.X25519),
    ).toEqual(identity.getPublicKey(KeyId.X25519));
    expect(bytesToBase64(identity.getPublicKey(KeyId.X25519)!)).toBe(
      identity.publicKey,
    );
  });

  it("requires the currently bound MajikKey to be unlocked before mutation", async () => {
    const mnemonic = await MajikKey.generateMnemonic();
    const key = await MajikKey.create(
      mnemonic,
      TEST_PASSPHRASE,
      "MUID locked-key test",
    );
    const identity = await MajikUniversalID.create(
      createUser(),
      key,
      { account_id: "muid-locked-key-test" },
    );
    const beforeHash = identity.hash;
    const beforeKeySet = identity.signingKeySet;

    key.lock();
    await expect(
      identity.addPublicKey(KeyId.ML_KEM_512, key, new Uint8Array(800).fill(1)),
    ).rejects.toBeInstanceOf(MajikUniversalIDKeyError);
    expect(identity.hash).toBe(beforeHash);
    expect(identity.signingKeySet).toEqual(beforeKeySet);

    await key.unlock(TEST_PASSPHRASE);
  });

  it("does not allow core public keys to be removed or independently replaced", async () => {
    const mnemonic = await MajikKey.generateMnemonic();
    const key = await MajikKey.create(
      mnemonic,
      TEST_PASSPHRASE,
      "MUID core-key test",
    );
    const identity = await MajikUniversalID.create(
      createUser(),
      key,
      { account_id: "muid-core-key-test" },
    );
    const beforeHash = identity.hash;

    await expect(
      identity.removePublicKey(KeyId.X25519, key),
    ).rejects.toThrow(/rotateKey/i);
    await expect(
      identity.updatePublicKey(KeyId.ED25519, key, new Uint8Array(32).fill(9)),
    ).rejects.toThrow(/rotateKey/i);
    expect(identity.hash).toBe(beforeHash);
    expect(identity.verifyIdentityAttestation()).toBe(true);
  });

  it("rejects registry namespaces that cannot represent a stored public key", async () => {
    const mnemonic = await MajikKey.generateMnemonic();
    const key = await MajikKey.create(
      mnemonic,
      TEST_PASSPHRASE,
      "MUID derived-key test",
    );
    const identity = await MajikUniversalID.create(
      createUser(),
      key,
      { account_id: "muid-derived-key-test" },
    );

    await expect(
      identity.addPublicKey(KeyId.SOL, key, new Uint8Array(32).fill(2)),
    ).rejects.toThrow(/enabled stored-key algorithm/i);
  });
});
