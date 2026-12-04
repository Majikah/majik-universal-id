/**
 * MajikUniversalIDMUID
 *
 * Domain-independent parser and serializer for the .muid binary container.
 * This class validates framing and wire structure only. It does not establish
 * identity trust or verify the embedded cryptographic attestation.
 */
import {
  MAX_MUID_FILE_BYTES,
  MAX_MUID_PAYLOAD_BYTES,
  MUID_CONTAINER_VERSION,
  MUID_FILE_EXTENSION,
  MUID_HEADER_LENGTH,
  MUID_MAGIC,
  MUID_MAGIC_LENGTH,
  MUID_MEDIA_TYPE,
  MUID_RESERVED_FLAGS,
} from "./core/muid/constants.js";
import { decodeMUIDCBOR, encodeMUIDCBOR } from "./core/muid/cbor.js";
import {
  muidDocumentFromCBOR,
  muidDocumentToCBOR,
} from "./core/muid/cbor-wire.js";
import type {
  MajikUniversalIDMUIDCanonicalJSON,
  MUIDFileLike,
  MUIDPublicKey,
} from "./core/muid/types.js";
import type { KeyId } from "@majikah/majik-key";
import { base64ToBytes } from "./core/utils.js";

function hasMagic(bytes: Uint8Array): boolean {
  if (bytes.byteLength < MUID_MAGIC_LENGTH) return false;
  for (let i = 0; i < MUID_MAGIC_LENGTH; i++) {
    if (bytes[i] !== MUID_MAGIC[i]) return false;
  }
  return true;
}

async function readPrefix(
  input: MUIDFileLike,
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
    "Unsupported MUID input; expected Blob, File, Uint8Array or ArrayBuffer",
  );
}

async function readAll(input: MUIDFileLike): Promise<Uint8Array> {
  if (input instanceof Uint8Array) {
    if (input.byteLength > MAX_MUID_FILE_BYTES) {
      throw new TypeError("MUID file exceeds the maximum supported size");
    }
    return Uint8Array.from(input);
  }
  if (input instanceof ArrayBuffer) {
    if (input.byteLength > MAX_MUID_FILE_BYTES) {
      throw new TypeError("MUID file exceeds the maximum supported size");
    }
    return new Uint8Array(input.slice(0));
  }
  if (typeof Blob !== "undefined" && input instanceof Blob) {
    if (input.size > MAX_MUID_FILE_BYTES) {
      throw new TypeError("MUID file exceeds the maximum supported size");
    }
    return new Uint8Array(await input.arrayBuffer());
  }
  throw new TypeError(
    "Unsupported MUID input; expected Blob, File, Uint8Array or ArrayBuffer",
  );
}

function parseContainer(input: Uint8Array): Uint8Array {
  if (input.byteLength < MUID_HEADER_LENGTH) {
    throw new TypeError("MUID container is shorter than its fixed header");
  }
  if (!hasMagic(input)) {
    throw new TypeError("Invalid MUID magic bytes");
  }

  const version = input[MUID_MAGIC_LENGTH];
  if (version !== MUID_CONTAINER_VERSION) {
    throw new TypeError("Unsupported MUID container version: " + version);
  }

  const flags = input[MUID_MAGIC_LENGTH + 1];
  if (flags !== MUID_RESERVED_FLAGS) {
    throw new TypeError("MUID reserved header byte must be zero");
  }

  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const payloadLength = view.getUint32(MUID_MAGIC_LENGTH + 2, false);
  if (payloadLength === 0) {
    throw new TypeError("MUID CBOR payload must not be empty");
  }
  if (payloadLength > MAX_MUID_PAYLOAD_BYTES) {
    throw new TypeError("MUID CBOR payload exceeds the maximum supported size");
  }

  const expectedLength = MUID_HEADER_LENGTH + payloadLength;
  if (input.byteLength !== expectedLength) {
    throw new TypeError(
      "MUID payload length mismatch: header declares " +
        payloadLength +
        " bytes, container contains " +
        Math.max(0, input.byteLength - MUID_HEADER_LENGTH),
    );
  }
  return input.slice(MUID_HEADER_LENGTH);
}

/**
 * Represents a validated, domain-independent .muid binary artifact.
 *
 * This class handles the fixed container header, CBOR encoding, payload shape,
 * and parser limits. It is deliberately independent of the account/domain
 * model and cannot establish whether the identity attestation is trusted.
 *
 * @remarks
 * Use MajikUniversalID.fromBundle() to combine this artifact with its compact
 * database projection and verify the identity hash and hybrid attestation.
 */
export class MajikUniversalIDMUID {
  readonly #document: MajikUniversalIDMUIDCanonicalJSON;

  private constructor(document: MajikUniversalIDMUIDCanonicalJSON) {
    this.#document = muidDocumentFromCBOR(muidDocumentToCBOR(document));
  }

  /**
   * Create a MUID artifact from its logical JSON document.
   *
   * The input is normalized through the JSON-to-CBOR and CBOR-to-JSON
   * adapters so that the retained representation passes the same structural
   * rules as a decoded artifact.
   *
   * @param document - Logical MUID document with namespaced keys, compact
   *   identity signature, and optional encrypted private envelope.
   * @returns A validated MUID artifact.
   * @throws {TypeError} If the document contains unsupported or malformed fields.
   */
  static fromDocument(
    document: MajikUniversalIDMUIDCanonicalJSON,
  ): MajikUniversalIDMUID {
    return new MajikUniversalIDMUID(document);
  }

  /**
   * Parse a complete .muid file or binary buffer.
   *
   * Validates the fixed header, declared payload length, CBOR structure, and
   * all document-level wire constraints.
   *
   * @param input - Blob/File, Uint8Array, or ArrayBuffer containing the full artifact.
   * @returns The structurally validated MUID artifact.
   * @throws {TypeError} If framing, size limits, CBOR, or document fields are invalid.
   */
  static async from(input: MUIDFileLike): Promise<MajikUniversalIDMUID> {
    const bytes = await readAll(input);
    const payload = parseContainer(bytes);
    return new MajikUniversalIDMUID(
      muidDocumentFromCBOR(decodeMUIDCBOR(payload)),
    );
  }

  /**
   * Check whether an input begins with the MUID magic prefix.
   *
   * This is intentionally a lightweight prefix test; it does not read or
   * validate the complete container.
   *
   * @param input - File-like input to inspect.
   * @returns True when the MUID magic bytes are present.
   */
  static async isMUID(input: MUIDFileLike): Promise<boolean> {
    return hasMagic(await readPrefix(input, MUID_MAGIC_LENGTH));
  }

  /**
   * Read the container version byte after confirming the MUID magic prefix.
   *
   * This is a header-only inspection, not full container validation.
   *
   * @param input - File-like input to inspect.
   * @returns Container version, or null if the magic prefix is absent or incomplete.
   */
  static async getVersion(input: MUIDFileLike): Promise<number | null> {
    const prefix = await readPrefix(input, MUID_MAGIC_LENGTH + 1);
    if (!hasMagic(prefix) || prefix.byteLength < MUID_MAGIC_LENGTH + 1) {
      return null;
    }
    return prefix[MUID_MAGIC_LENGTH];
  }

  /**
   * Return a detached list of every namespaced public key in this artifact.
   *
   * Each key is returned as raw bytes, matching Majik Key's public-key API.
   * Mutating the returned objects or byte arrays cannot change this artifact.
   *
   * @returns All public keys recorded by the artifact.
   */
  getPublicKeys(): MUIDPublicKey[] {
    return this.#document.signing_key.keys.map((entry) => ({
      id: entry.id,
      publicKey: base64ToBytes(entry.publicKey),
    }));
  }

  /**
   * Resolve a public key from this artifact by its Majik Key namespace.
   *
   * @param namespace - Registered Majik Key identifier, such as KeyId.X25519.
   * @returns A detached raw public key, or undefined when the namespace is absent.
   */
  getPublicKey(namespace: KeyId): Uint8Array | undefined {
    const entry = this.#document.signing_key.keys.find(
      (candidate) => candidate.id === namespace,
    );
    return entry ? base64ToBytes(entry.publicKey) : undefined;
  }

  /**
   * Parse a complete MUID artifact and return its namespaced public keys.
   *
   * This performs structural validation only. It does not verify the identity
   * hash or hybrid attestation; use MajikUniversalID.fromBundle() before
   * trusting the identity represented by the artifact.
   *
   * @param input - Complete MUID file or binary buffer.
   * @returns All public keys recorded by the artifact.
   * @throws {TypeError} If the container or key set is malformed.
   */
  static async getPublicKeys(input: MUIDFileLike): Promise<MUIDPublicKey[]> {
    const artifact = await MajikUniversalIDMUID.from(input);
    return artifact.getPublicKeys();
  }

  /**
   * Parse a complete MUID artifact and resolve one public key by namespace.
   *
   * This performs structural validation only; it is not an identity trust decision.
   *
   * @param input - Complete MUID file or binary buffer.
   * @param namespace - Registered Majik Key identifier to resolve.
   * @returns A detached raw public key, or undefined when the namespace is absent.
   * @throws {TypeError} If the container or key set is malformed.
   */
  static async getPublicKey(
    input: MUIDFileLike,
    namespace: KeyId,
  ): Promise<Uint8Array | undefined> {
    const artifact = await MajikUniversalIDMUID.from(input);
    return artifact.getPublicKey(namespace);
  }


  /**
   * Return a detached JSON-compatible copy of the logical document.
   *
   * @returns The logical document with binary fields represented as Base64 strings.
   */
  toJSON(): MajikUniversalIDMUIDCanonicalJSON {
    return JSON.parse(
      JSON.stringify(this.#document),
    ) as MajikUniversalIDMUIDCanonicalJSON;
  }

  /**
   * Encode and return the CBOR payload without the outer container header.
   *
   * @returns A new Uint8Array containing exactly one CBOR root data item.
   */
  toCBOR(): Uint8Array {
    return encodeMUIDCBOR(muidDocumentToCBOR(this.#document));
  }

  /**
   * Encode the complete .muid artifact, including its fixed header.
   *
   * @returns A new Uint8Array containing the MUID header followed by the CBOR payload.
   */
  toBytes(): Uint8Array {
    const payload = this.toCBOR();
    const output = new Uint8Array(MUID_HEADER_LENGTH + payload.byteLength);
    output.set(MUID_MAGIC, 0);
    output[MUID_MAGIC_LENGTH] = MUID_CONTAINER_VERSION;
    output[MUID_MAGIC_LENGTH + 1] = MUID_RESERVED_FLAGS;

    const view = new DataView(
      output.buffer,
      output.byteOffset,
      output.byteLength,
    );
    view.setUint32(MUID_MAGIC_LENGTH + 2, payload.byteLength, false);
    output.set(payload, MUID_HEADER_LENGTH);
    return output;
  }

  /**
   * Wrap the complete artifact bytes in a Blob using the registered MUID media type.
   *
   * @returns A Blob containing the complete .muid binary container.
   */
  toBlob(): Blob {
    const bytes = this.toBytes();
    const buffer = bytes.buffer.slice(
      bytes.byteOffset,
      bytes.byteOffset + bytes.byteLength,
    ) as ArrayBuffer;
    return new Blob([buffer], { type: MUID_MEDIA_TYPE });
  }

  /** Return the canonical file extension for MUID artifacts. */
  static get fileExtension(): typeof MUID_FILE_EXTENSION {
    return MUID_FILE_EXTENSION;
  }

  /** Return the registered media type for MUID artifacts. */
  static get mediaType(): typeof MUID_MEDIA_TYPE {
    return MUID_MEDIA_TYPE;
  }
}

// Freeze static methods
Object.freeze(MajikUniversalIDMUID);

// Freeze instance methods
Object.freeze(MajikUniversalIDMUID.prototype);
