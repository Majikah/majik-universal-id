/**
 * Ordinary CBOR map/byte-string codec for MUID.
 *
 * The preflight scanner bounds nesting and item counts before cbor-x builds
 * an object graph. Only definite-length, untagged CBOR is needed by the MUID
 * v1 writer and is accepted by this reader.
 */
import { decodeMultiple, encode } from "cbor-x";
import {
  MAX_MUID_CBOR_DEPTH,
  MAX_MUID_CBOR_ITEMS,
  MAX_MUID_PAYLOAD_BYTES,
} from "./constants.js";

function assertSafeCBORValue(input: unknown): void {
  type Frame = { value: unknown; depth: number; exit?: boolean };
  const stack: Frame[] = [{ value: input, depth: 0 }];
  const active = new WeakSet<object>();
  let nodes = 0;
  let bytes = 0;

  while (stack.length > 0) {
    const frame = stack.pop()!;
    const value = frame.value;

    if (frame.exit) {
      active.delete(value as object);
      continue;
    }

    nodes++;
    if (nodes > MAX_MUID_CBOR_ITEMS) {
      throw new TypeError("MUID CBOR value exceeds the maximum item count");
    }
    if (frame.depth > MAX_MUID_CBOR_DEPTH) {
      throw new TypeError("MUID CBOR value exceeds the maximum nesting depth");
    }

    if (
      value === null ||
      typeof value === "boolean" ||
      (typeof value === "number" && Number.isFinite(value))
    ) {
      bytes += 9;
      continue;
    }
    if (typeof value === "string") {
      bytes += value.length * 3 + 9;
      if (bytes > MAX_MUID_PAYLOAD_BYTES) {
        throw new TypeError("MUID CBOR value exceeds the maximum supported size");
      }
      continue;
    }
    if (value instanceof Uint8Array) {
      bytes += value.byteLength + 9;
      if (value.byteLength > MAX_MUID_PAYLOAD_BYTES ||
          bytes > MAX_MUID_PAYLOAD_BYTES) {
        throw new TypeError("MUID CBOR byte strings exceed the maximum supported size");
      }
      continue;
    }
    if (typeof value !== "object" || value === undefined) {
      throw new TypeError("MUID CBOR value contains an unsupported data type");
    }

    const objectValue = value as object;
    if (active.has(objectValue)) {
      throw new TypeError("MUID CBOR value contains a cyclic object reference");
    }
    active.add(objectValue);
    stack.push({ value, depth: frame.depth, exit: true });

    const prototype = Object.getPrototypeOf(objectValue);
    if (Array.isArray(value)) {
      if (prototype !== Array.prototype || value.length > MAX_MUID_CBOR_ITEMS) {
        throw new TypeError("MUID CBOR arrays must be bounded standard arrays");
      }
      bytes += value.length + 9;
      if (bytes > MAX_MUID_PAYLOAD_BYTES) {
        throw new TypeError("MUID CBOR value exceeds the maximum supported size");
      }
      for (let i = value.length - 1; i >= 0; i--) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
        if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
          throw new TypeError("MUID CBOR arrays must not be sparse or accessor-backed");
        }
        stack.push({ value: descriptor.value, depth: frame.depth + 1 });
      }
      continue;
    }

    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("MUID CBOR maps must be plain objects");
    }
    const keys = Reflect.ownKeys(objectValue);
    if (keys.some((key) => typeof key !== "string")) {
      throw new TypeError("MUID CBOR maps must not contain symbol keys");
    }
    bytes += keys.length * 8 + 9;
    if (bytes > MAX_MUID_PAYLOAD_BYTES) {
      throw new TypeError("MUID CBOR value exceeds the maximum supported size");
    }
    for (let i = keys.length - 1; i >= 0; i--) {
      const key = keys[i] as string;
      if (key === "__proto__" || key === "prototype") {
        throw new TypeError("MUID CBOR map contains a forbidden property name");
      }
      const descriptor = Object.getOwnPropertyDescriptor(objectValue, key);
      if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
        throw new TypeError("MUID CBOR map entries must be enumerable data properties");
      }
      bytes += key.length * 3;
      stack.push({ value: descriptor.value, depth: frame.depth + 1 });
    }
  }

  if (bytes > MAX_MUID_PAYLOAD_BYTES) {
    throw new TypeError("MUID CBOR value exceeds the maximum supported size");
  }
}

function preflightCBOR(bytes: Uint8Array): void {
  let offset = 0;
  let items = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });

  const readArgument = (additional: number): number => {
    if (additional < 24) return additional;
    let width: number;
    if (additional === 24) width = 1;
    else if (additional === 25) width = 2;
    else if (additional === 26) width = 4;
    else if (additional === 27) width = 8;
    else {
      throw new TypeError("MUID CBOR indefinite or reserved lengths are not supported");
    }

    if (offset + width > bytes.byteLength) {
      throw new TypeError("Malformed MUID CBOR: truncated argument");
    }

    let value: number;
    if (width === 1) {
      value = bytes[offset];
    } else if (width === 2) {
      value = (bytes[offset] << 8) | bytes[offset + 1];
    } else if (width === 4) {
      value = new DataView(
        bytes.buffer,
        bytes.byteOffset + offset,
        4,
      ).getUint32(0, false);
    } else {
      const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
      const high = view.getUint32(0, false);
      const low = view.getUint32(4, false);
      value = high * 0x1_0000_0000 + low;
      if (!Number.isSafeInteger(value)) {
        throw new TypeError("MUID CBOR integer or length exceeds the safe range");
      }
    }
    offset += width;
    return value;
  };

  const readItem = (depth: number): void => {
    items++;
    if (items > MAX_MUID_CBOR_ITEMS) {
      throw new TypeError("MUID CBOR exceeds the maximum supported item count");
    }
    if (depth > MAX_MUID_CBOR_DEPTH) {
      throw new TypeError("MUID CBOR exceeds the maximum supported nesting depth");
    }
    if (offset >= bytes.byteLength) {
      throw new TypeError("Malformed MUID CBOR: truncated data item");
    }

    const initial = bytes[offset++];
    const major = initial >>> 5;
    const additional = initial & 0x1f;

    if (major === 7) {
      if (additional === 31) {
        throw new TypeError("Malformed MUID CBOR: break code is not valid here");
      }
      if (additional <= 23) return;
      const width = additional === 24 ? 1 :
        additional === 25 ? 2 :
        additional === 26 ? 4 :
        additional === 27 ? 8 : 0;
      if (width === 0 || offset + width > bytes.byteLength) {
        throw new TypeError("Malformed MUID CBOR: invalid simple or floating value");
      }
      offset += width;
      return;
    }

    const argument = readArgument(additional);
    const length = argument;
    if (major === 0 || major === 1) return;

    if (major === 2 || major === 3) {
      if (length > MAX_MUID_PAYLOAD_BYTES || offset + length > bytes.byteLength) {
        throw new TypeError("Malformed MUID CBOR: byte/text string length exceeds input");
      }
      if (major === 3) {
        try {
          decoder.decode(bytes.subarray(offset, offset + length));
        } catch (error) {
          throw new TypeError("Malformed MUID CBOR: invalid UTF-8 text string", {
            cause: error,
          });
        }
      }
      offset += length;
      return;
    }

    if (major === 4) {
      if (length > MAX_MUID_CBOR_ITEMS) {
        throw new TypeError("MUID CBOR array exceeds the maximum supported length");
      }
      for (let i = 0; i < length; i++) readItem(depth + 1);
      return;
    }

    if (major === 5) {
      if (length > Math.floor(MAX_MUID_CBOR_ITEMS / 2)) {
        throw new TypeError("MUID CBOR map exceeds the maximum supported length");
      }
      for (let i = 0; i < length * 2; i++) readItem(depth + 1);
      return;
    }

    // cbor-x uses tag 259 for JavaScript object maps and tag 105 plus
    // implementation-defined ranges for its record extension. These bounded
    // tags are retained for compatibility with existing MUID artifacts.
    // All other semantic tags remain forbidden in MUID v1.
    if (major === 6) {
      const tag = argument;

      // cbor-x uses tag 64 for Uint8Array values. Require the tagged value
      // to be a CBOR byte string, not an arbitrary nested object.
      if (tag === 64) {
        if (offset >= bytes.byteLength || (bytes[offset] >>> 5) !== 2) {
          throw new TypeError(
            "MUID CBOR tag 64 must wrap a byte string",
          );
        }
        readItem(depth + 1);
        return;
      }

      // cbor-x uses tag 259 for object maps and tag 105 plus implementation-
      // defined ranges for record structures. These bounded tags are retained
      // for compatibility with existing MUID artifacts.
      if (
        tag !== 105 &&
        tag !== 259 &&
        !(tag >= 26880 && tag <= 27135) &&
        !(tag >= 57344 && tag <= 57599)
      ) {
        throw new TypeError("MUID CBOR semantic tag is not supported: " + tag);
      }
      readItem(depth + 1);
      return;
    }
    throw new TypeError("Malformed MUID CBOR: unsupported major type");
  };

  if (bytes.byteLength === 0) {
    throw new TypeError("MUID CBOR input must not be empty");
  }
  if (bytes[0] === 0xff) {
    throw new TypeError("Malformed MUID CBOR: break code cannot appear at the top level");
  }

  readItem(0);
  if (offset !== bytes.byteLength) {
    throw new TypeError("Malformed MUID CBOR: trailing data after the top-level item");
  }
}

/**
 * Encode a validated logical value as one bounded CBOR data item.
 *
 * The encoder rejects unsupported object graphs and enforces payload, depth, and item-count limits.
 *
 * @param value - JSON-like or CBOR-native value to encode.
 * @returns Encoded CBOR payload bytes.
 */
export function encodeMUIDCBOR(value: unknown): Uint8Array {
  assertSafeCBORValue(value);
  const encoded = Uint8Array.from(encode(value));
  if (encoded.byteLength === 0) {
    throw new TypeError("MUID CBOR payload must not be empty");
  }
  if (encoded.byteLength > MAX_MUID_PAYLOAD_BYTES) {
    throw new TypeError(
      "MUID CBOR payload exceeds the maximum supported size of " +
        MAX_MUID_PAYLOAD_BYTES +
        " bytes",
    );
  }
  return encoded;
}

/** Decode exactly one bounded, untagged CBOR top-level data item. */
export function decodeMUIDCBOR(input: Uint8Array | ArrayBuffer): unknown {
  const inputBytes =
    input instanceof Uint8Array ? input : new Uint8Array(input);

  if (inputBytes.byteLength === 0) {
    throw new TypeError("MUID CBOR input must not be empty");
  }
  if (inputBytes.byteLength > MAX_MUID_PAYLOAD_BYTES) {
    throw new TypeError(
      "MUID CBOR input exceeds the maximum supported size of " +
        MAX_MUID_PAYLOAD_BYTES +
        " bytes",
    );
  }

  // Copy the exact caller-selected view; adjacent backing-buffer bytes are
  // neither decoded nor allowed to influence the parser.
  const bytes = Uint8Array.from(inputBytes);
  preflightCBOR(bytes);

  let value: unknown;
  let count = 0;
  decodeMultiple(bytes, (decoded) => {
    count++;
    if (count > 1) {
      throw new TypeError("Malformed MUID CBOR: expected exactly one top-level data item");
    }
    value = decoded;
  });

  if (count !== 1) {
    throw new TypeError("Malformed MUID CBOR: expected exactly one top-level data item");
  }
  return value;
}
