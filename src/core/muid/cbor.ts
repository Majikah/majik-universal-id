/**
 * Ordinary CBOR map/byte-string codec for MUID.
 *
 * Mirrors MJKSIG codec conventions: native byte strings, exact single-item
 * decoding, defensive copies and explicit size limits. No cbor-x record
 * extensions are used. This codec does not verify identity signatures.
 */
import { decodeMultiple, encode } from "cbor-x";
import { MAX_MUID_PAYLOAD_BYTES } from "./constants.js";

export function encodeMUIDCBOR(value: unknown): Uint8Array {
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

/** Decode exactly one top-level CBOR item; trailing CBOR items are rejected. */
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

  // Decode only the caller's selected view, never adjacent backing-buffer data.
  const bytes = Uint8Array.from(inputBytes);
  if (bytes[0] === 0xff) {
    throw new TypeError(
      "Malformed MUID CBOR: break code cannot appear at the top level",
    );
  }

  const values: unknown[] = [];
  decodeMultiple(bytes, (value) => values.push(value));
  if (values.length !== 1) {
    throw new TypeError(
      "Malformed MUID CBOR: expected exactly one top-level data item",
    );
  }
  return values[0];
}
