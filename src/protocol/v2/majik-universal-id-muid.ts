/**
 * MajikUniversalIDMUIDV2
 *
 * Domain-independent parser and serializer for MUID binary container V2.
 * It validates framing, the V2 CBOR schema, key-registry relationships and
 * the identity transcript commitment. Cryptographic signature verification
 * is an explicit follow-up operation and self-contained keys are not an
 * external trust anchor.
 */
import { MajikSignatureRecordV2 } from "@majikah/majik-signature";
import type {
  ExpectedSignerV2,
  VerificationResultV2,
} from "@majikah/majik-signature";
import {
  MAX_MUID_V2_FILE_BYTES,
  MAX_MUID_V2_PAYLOAD_BYTES,
  MUID_V2_CONTAINER_VERSION,
  MUID_V2_FILE_EXTENSION,
  MUID_V2_HEADER_LENGTH,
  MUID_V2_MAGIC,
  MUID_V2_MAGIC_LENGTH,
  MUID_V2_MEDIA_TYPE,
  MUID_V2_RESERVED_FLAGS,
} from "./constants.js";
import {
  decodeMUIDV2CBOR,
  encodeMUIDV2CBOR,
  buildMUIDV2IdentityTranscript,
} from "./cbor-wire.js";
import type {
  MajikUniversalIDMUIDV2JSON,
  MUIDV2IdentityInput,
  MUIDV2PublicKey,
} from "./types.js";
import { base64ToBytes } from "../../core/utils.js";

export type MUIDV2FileLike = Blob | Uint8Array | ArrayBuffer;

function hasMagic(bytes: Uint8Array): boolean {
  if (bytes.byteLength < MUID_V2_MAGIC_LENGTH) return false;
  for (let i = 0; i < MUID_V2_MAGIC_LENGTH; i++) {
    if (bytes[i] !== MUID_V2_MAGIC[i]) return false;
  }
  return true;
}

async function readPrefix(
  input: MUIDV2FileLike,
  length: number,
): Promise<Uint8Array> {
  if (input instanceof Uint8Array) {
    return Uint8Array.from(input.subarray(0, length));
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input.slice(0, length));
  }
  if (typeof Blob !== "undefined" && input instanceof Blob) {
    return new Uint8Array(await input.slice(0, length).arrayBuffer());
  }
  throw new TypeError(
    "Unsupported MUID V2 input; expected Blob, File, Uint8Array or ArrayBuffer",
  );
}

async function readAll(input: MUIDV2FileLike): Promise<Uint8Array> {
  if (input instanceof Uint8Array) {
    if (input.byteLength > MAX_MUID_V2_FILE_BYTES) {
      throw new TypeError("MUID V2 file exceeds the maximum supported size");
    }
    return Uint8Array.from(input);
  }
  if (input instanceof ArrayBuffer) {
    if (input.byteLength > MAX_MUID_V2_FILE_BYTES) {
      throw new TypeError("MUID V2 file exceeds the maximum supported size");
    }
    return new Uint8Array(input.slice(0));
  }
  if (typeof Blob !== "undefined" && input instanceof Blob) {
    if (input.size > MAX_MUID_V2_FILE_BYTES) {
      throw new TypeError("MUID V2 file exceeds the maximum supported size");
    }
    return new Uint8Array(await input.arrayBuffer());
  }
  throw new TypeError(
    "Unsupported MUID V2 input; expected Blob, File, Uint8Array or ArrayBuffer",
  );
}

function parseContainer(input: Uint8Array): Uint8Array {
  if (input.byteLength < MUID_V2_HEADER_LENGTH) {
    throw new TypeError("MUID V2 container is shorter than its fixed header");
  }
  if (!hasMagic(input)) {
    throw new TypeError("Invalid MUID magic bytes");
  }
  const version = input[MUID_V2_MAGIC_LENGTH];
  if (version !== MUID_V2_CONTAINER_VERSION) {
    throw new TypeError("Unsupported MUID container version: " + version);
  }
  const flags = input[MUID_V2_MAGIC_LENGTH + 1];
  if (flags !== MUID_V2_RESERVED_FLAGS) {
    throw new TypeError("MUID V2 reserved header byte must be zero");
  }

  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const payloadLength = view.getUint32(MUID_V2_MAGIC_LENGTH + 2, false);
  if (payloadLength === 0) {
    throw new TypeError("MUID V2 CBOR payload must not be empty");
  }
  if (payloadLength > MAX_MUID_V2_PAYLOAD_BYTES) {
    throw new TypeError("MUID V2 CBOR payload exceeds the maximum supported size");
  }

  const expectedLength = MUID_V2_HEADER_LENGTH + payloadLength;
  if (input.byteLength !== expectedLength) {
    throw new TypeError(
      "MUID V2 payload length mismatch: header declares " +
        payloadLength +
        " bytes, container contains " +
        Math.max(0, input.byteLength - MUID_V2_HEADER_LENGTH),
    );
  }
  return input.slice(MUID_V2_HEADER_LENGTH);
}

/**
 * A validated, domain-independent MUID V2 binary artifact.
 *
 * Parsing enforces structure and ensures the embedded Signature V2 content
 * hash commits to the canonical identity transcript. Call
 * verifyIdentityAttestation() to verify the signature itself. That method
 * uses the public keys embedded in this artifact; applications must still
 * compare its signer fingerprint and keys with an independently trusted
 * identity source before treating the identity as trusted.
 */
export class MajikUniversalIDMUIDV2 {
  readonly #document: MajikUniversalIDMUIDV2JSON;

  private constructor(document: MajikUniversalIDMUIDV2JSON) {
    this.#document = decodeMUIDV2CBOR(encodeMUIDV2CBOR(document));
  }

  /** Create a V2 artifact from its logical JSON document. */
  static fromDocument(
    document: MajikUniversalIDMUIDV2JSON,
  ): MajikUniversalIDMUIDV2 {
    return new MajikUniversalIDMUIDV2(document);
  }

  /** Parse a complete V2 .muid file or binary buffer. */
  static async from(input: MUIDV2FileLike): Promise<MajikUniversalIDMUIDV2> {
    const bytes = await readAll(input);
    const payload = parseContainer(bytes);
    return new MajikUniversalIDMUIDV2(decodeMUIDV2CBOR(payload));
  }

  /** Lightweight prefix check; does not validate the container version or payload. */
  static async isMUID(input: MUIDV2FileLike): Promise<boolean> {
    return hasMagic(await readPrefix(input, MUID_V2_MAGIC_LENGTH));
  }

  /**
   * Read the outer container version. This is header-only inspection and does
   * not validate the remaining header or CBOR payload.
   */
  static async getVersion(input: MUIDV2FileLike): Promise<number | null> {
    const prefix = await readPrefix(input, MUID_V2_MAGIC_LENGTH + 1);
    if (!hasMagic(prefix) || prefix.byteLength < MUID_V2_MAGIC_LENGTH + 1) {
      return null;
    }
    return prefix[MUID_V2_MAGIC_LENGTH];
  }

  /** Return detached public-key bytes from the V2 key registry. */
  getPublicKeys(): MUIDV2PublicKey[] {
    return this.#document.signingKey.keys.map((entry) => ({
      id: entry.id,
      publicKey: base64ToBytes(entry.publicKey),
    }));
  }

  /** Resolve one public key by its registered Majik Key identifier. */
  getPublicKey(namespace: MUIDV2PublicKey["id"]): Uint8Array | undefined {
    const entry = this.#document.signingKey.keys.find(
      (candidate) => candidate.id === namespace,
    );
    return entry ? base64ToBytes(entry.publicKey) : undefined;
  }

  /** Parse and structurally validate an artifact before returning its key list. */
  static async getPublicKeys(input: MUIDV2FileLike): Promise<MUIDV2PublicKey[]> {
    return (await MajikUniversalIDMUIDV2.from(input)).getPublicKeys();
  }

  /** Parse and resolve one public key by namespace. */
  static async getPublicKey(
    input: MUIDV2FileLike,
    namespace: MUIDV2PublicKey["id"],
  ): Promise<Uint8Array | undefined> {
    return (await MajikUniversalIDMUIDV2.from(input)).getPublicKey(namespace);
  }

  /** Return a detached JSON-compatible copy of the logical V2 document. */
  toJSON(): MajikUniversalIDMUIDV2JSON {
    return JSON.parse(JSON.stringify(this.#document)) as MajikUniversalIDMUIDV2JSON;
  }

  /** Return the canonical identity transcript covered by the V2 attestation. */
  buildIdentityTranscript(): Uint8Array {
    const input: MUIDV2IdentityInput = {
      id: this.#document.id,
      userId: this.#document.userId,
      accountId: this.#document.accountId,
      username: this.#document.username,
      createdAt: this.#document.createdAt,
      signingKey: this.#document.signingKey,
      ...(this.#document.privateInfo !== undefined
        ? { privateInfo: this.#document.privateInfo }
        : {}),
    };
    return buildMUIDV2IdentityTranscript(input);
  }

  /**
   * Verify the cryptographic attestation against the key material embedded in
   * this artifact. This establishes self-consistency, not external identity
   * trust; callers must separately bind these keys to a trusted account.
   */
  async verifyIdentityAttestation(): Promise<VerificationResultV2> {
    const signature = MajikSignatureRecordV2.fromJSON(this.#document.signature);
    const expectedSigner: ExpectedSignerV2 = {
      signerId: this.#document.signingKey.fingerprint as ExpectedSignerV2["signerId"],
      keys: signature.toJSON().keys,
    };
    return MajikSignatureRecordV2.verify(
      this.buildIdentityTranscript(),
      signature,
      expectedSigner,
    );
  }

  /** Encode the CBOR payload without the outer container header. */
  toCBOR(): Uint8Array {
    return encodeMUIDV2CBOR(this.#document);
  }

  /** Encode the complete V2 .muid artifact, including its fixed header. */
  toBytes(): Uint8Array {
    const payload = this.toCBOR();
    if (
      payload.byteLength === 0 ||
      payload.byteLength > MAX_MUID_V2_PAYLOAD_BYTES
    ) {
      throw new TypeError("MUID V2 payload exceeds the maximum supported size");
    }
    const output = new Uint8Array(MUID_V2_HEADER_LENGTH + payload.byteLength);
    output.set(MUID_V2_MAGIC, 0);
    output[MUID_V2_MAGIC_LENGTH] = MUID_V2_CONTAINER_VERSION;
    output[MUID_V2_MAGIC_LENGTH + 1] = MUID_V2_RESERVED_FLAGS;

    const view = new DataView(
      output.buffer,
      output.byteOffset,
      output.byteLength,
    );
    view.setUint32(MUID_V2_MAGIC_LENGTH + 2, payload.byteLength, false);
    output.set(payload, MUID_V2_HEADER_LENGTH);
    return output;
  }

  /** Wrap the complete V2 artifact bytes in a Blob using the MUID media type. */
  toBlob(): Blob {
    const bytes = this.toBytes();
    const buffer = bytes.buffer.slice(
      bytes.byteOffset,
      bytes.byteOffset + bytes.byteLength,
    ) as ArrayBuffer;
    return new Blob([buffer], { type: MUID_V2_MEDIA_TYPE });
  }

  /** Returns the `.muid` extension used for V2 artifacts. */
  static get fileExtension(): typeof MUID_V2_FILE_EXTENSION {
    return MUID_V2_FILE_EXTENSION;
  }

  /** Returns the IANA media type assigned to MUID artifacts. */
  static get mediaType(): typeof MUID_V2_MEDIA_TYPE {
    return MUID_V2_MEDIA_TYPE;
  }
}
