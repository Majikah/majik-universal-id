import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikUser } from "@thezelijah/majik-user";
import { MajikUniversalID } from "../src/majik-universal-id.js";
import { MajikUniversalIDMUID } from "../src/majik-universal-id-muid.js";

describe("MUID namespaced public-key management", () => {
  let key: MajikKey;
  let mnemonic: string;
  let identity: MajikUniversalID;
  const passphrase = "muid-key-management-passphrase";

  beforeAll(async () => {
    mnemonic = await MajikKey.generateMnemonic();
    key = await MajikKey.create(mnemonic, passphrase, "MUID key management");
    const user = MajikUser.initialize("muid-keys@majikah.solutions", "MUID Keys", "muid-keys-credential");
    user.updateMetadata({
      name: { first_name: "MUID", last_name: "Keys" },
      birthdate: "1990-01-01",
      gender: "Male",
    });
    user.updateSettings({ system: { isRestricted: false }, notifications: true });
    identity = await MajikUniversalID.create(user, key, { account_id: "muid-key-management" });
  }, 120000);

  it("reads namespaced public keys from an identity and a MUID file", async () => {
    const bytes = identity.toMUIDBytes();
    const instanceKeys = identity.getPublicKeys();
    const parsedKeys = await MajikUniversalIDMUID.getPublicKeys(bytes);
    const staticKeys = await MajikUniversalID.getPublicKeys(bytes);
    expect(instanceKeys.map((entry) => entry.id)).toContain(KeyId.X25519);
    expect(parsedKeys.map((entry) => entry.id)).toEqual(instanceKeys.map((entry) => entry.id));
    expect(staticKeys.map((entry) => entry.id)).toEqual(instanceKeys.map((entry) => entry.id));
    expect(identity.getPublicKey(KeyId.ED25519)).toBeInstanceOf(Uint8Array);
    expect(await MajikUniversalID.getPublicKey(bytes, KeyId.ED25519)).toBeInstanceOf(Uint8Array);
  });

  it("adds, updates, and removes an optional key only with the matching unlocked key", async () => {
    await key.addKeys([KeyId.BTC], mnemonic, passphrase);
    await expect(identity.addPublicKey(KeyId.BTC, key)).resolves.toBe(identity);
    expect(identity.getPublicKeys().some((entry) => entry.id === KeyId.BTC)).toBe(true);
    await expect(identity.addPublicKey(KeyId.BTC, key)).rejects.toThrow(/already exists/);
    await expect(identity.updatePublicKey(KeyId.BTC, key)).resolves.toBe(identity);
    await expect(identity.removePublicKey(KeyId.BTC, key)).resolves.toBe(identity);
    expect(identity.getPublicKey(KeyId.BTC)).toBeUndefined();
  });

  it("does not allow removing core keys or mutating with a locked key", async () => {
    await expect(identity.removePublicKey(KeyId.X25519, key)).rejects.toThrow(/Core identity keys/);
    key.lock();
    await expect(identity.addPublicKey(KeyId.BTC, key)).rejects.toThrow(/unlocked MajikKey/);
    await key.unlock(passphrase);
  });
});
