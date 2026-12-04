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
  MajikUniversalIDMUIDDocumentJSON,
  MUIDFileLike,
} from "./core/muid/types.js";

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
 * Represents a validated, domain-independent `.muid` binary artifact.
 *
 * This class handles container framing, CBOR conversion, and structural validation. It does not verify the owning identity's hash or hybrid attestation; use `MajikUniversalID.fromBundle()` when making an identity trust decision.
 */
export class MajikUniversalIDMUID {
  readonly #document: MajikUniversalIDMUIDDocumentJSON;

  private constructor(document: MajikUniversalIDMUIDDocumentJSON) {
    this.#document = muidDocumentFromCBOR(muidDocumentToCBOR(document));
  }

  /** Build a validated .muid artifact from its logical JSON document. */
  static fromDocument(
    document: MajikUniversalIDMUIDDocumentJSON,
  ): MajikUniversalIDMUID {
    return new MajikUniversalIDMUID(document);
  }

  /** Parse and validate a complete .muid file or binary buffer. */
  static async from(input: MUIDFileLike): Promise<MajikUniversalIDMUID> {
    const bytes = await readAll(input);
    const payload = parseContainer(bytes);
    return new MajikUniversalIDMUID(
      muidDocumentFromCBOR(decodeMUIDCBOR(payload)),
    );
  }

  /** True when the input begins with the four-byte MUID magic prefix. */
  static async isMUID(input: MUIDFileLike): Promise<boolean> {
    return hasMagic(await readPrefix(input, MUID_MAGIC_LENGTH));
  }

  /** Return the container version when the MUID magic prefix is present. */
  static async getVersion(input: MUIDFileLike): Promise<number | null> {
    const prefix = await readPrefix(input, MUID_MAGIC_LENGTH + 1);
    if (!hasMagic(prefix) || prefix.byteLength < MUID_MAGIC_LENGTH + 1) {
      return null;
    }
    return prefix[MUID_MAGIC_LENGTH];
  }

  /** Return a defensive JSON-compatible copy of the logical document. */
  toJSON(): MajikUniversalIDMUIDDocumentJSON {
    return JSON.parse(JSON.stringify(this.#document)) as MajikUniversalIDMUIDDocumentJSON;
  }

  /** Return the CBOR payload without the outer .muid container header. */
  toCBOR(): Uint8Array {
    return encodeMUIDCBOR(muidDocumentToCBOR(this.#document));
  }

  /** Return the complete framed .muid binary container. */
  toBytes(): Uint8Array {
    const payload = this.toCBOR();
    const output = new Uint8Array(MUID_HEADER_LENGTH + payload.byteLength);
    output.set(MUID_MAGIC, 0);
    output[MUID_MAGIC_LENGTH] = MUID_CONTAINER_VERSION;
    output[MUID_MAGIC_LENGTH + 1] = MUID_RESERVED_FLAGS;

    const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
    view.setUint32(MUID_MAGIC_LENGTH + 2, payload.byteLength, false);
    output.set(payload, MUID_HEADER_LENGTH);
    return output;
  }

  /** Return a Blob with the registered MUID media type. */
  toBlob(): Blob {
    const bytes = this.toBytes();
    const buffer = bytes.buffer.slice(
      bytes.byteOffset,
      bytes.byteOffset + bytes.byteLength,
    ) as ArrayBuffer;
    return new Blob([buffer], { type: MUID_MEDIA_TYPE });
  }

  static get fileExtension(): typeof MUID_FILE_EXTENSION {
    return MUID_FILE_EXTENSION;
  }

  static get mediaType(): typeof MUID_MEDIA_TYPE {
    return MUID_MEDIA_TYPE;
  }
}


// Freeze static methods
Object.freeze(MajikUniversalIDMUID);

// Freeze instance methods
Object.freeze(MajikUniversalIDMUID.prototype);
