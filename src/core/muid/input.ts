/**
 * Shared preflight guards for untrusted MUID JSON inputs.
 *
 * These checks run before JSON.parse/atob-heavy operations and before object
 * cloning. They intentionally accept plain JSON-compatible objects only.
 */
import {
  MAX_MUID_JSON_BYTES,
  MAX_MUID_JSON_DEPTH,
  MAX_MUID_JSON_NODES,
} from "./constants.js";

const BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

const encoder = new TextEncoder();

function utf8Length(value: string, path: string): number {
  if (value.length > maxBytes) {
    throw new TypeError(path + " exceeds the maximum supported string size");
  }
  return encoder.encode(value).byteLength;
}

/** Check an incoming JSON string's UTF-8 byte size before parsing it. */
export function assertSafeJSONString(
  value: unknown,
  path = "MUID JSON",
  maxBytes = MAX_MUID_JSON_BYTES,
): asserts value is string {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(path + " must be a non-empty string");
  }
  if (value.length > MAX_MUID_JSON_BYTES) {
    throw new TypeError(
      path + " exceeds the maximum supported size of " +
        maxBytes + " bytes",
    );
  }
  if (encoder.encode(value).byteLength > maxBytes) {
    throw new TypeError(
      path + " exceeds the maximum supported size of " +
        maxBytes + " bytes",
    );
  }

  // Reject deeply nested or extremely fragmented JSON before invoking the
  // native parser. Braces inside quoted strings and escaped quotes are ignored.
  let depth = 0;
  let tokens = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < value.length; i++) {
    const char = value[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      inString = true;
      tokens++;
    } else if (char === "{" || char === "[") {
      depth++;
      tokens++;
      if (depth > MAX_MUID_JSON_DEPTH) {
        throw new TypeError(
          path + " exceeds the maximum supported nesting depth of " +
            MAX_MUID_JSON_DEPTH,
        );
      }
    } else if (char === "}" || char === "]") {
      depth--;
      if (depth < 0) throw new TypeError(path + " has unbalanced JSON delimiters");
    } else if (char === "," || char === ":") {
      tokens++;
    }
    if (tokens > MAX_MUID_JSON_NODES * 2) {
      throw new TypeError(path + " exceeds the maximum supported JSON token count");
    }
  }
  if (inString || depth !== 0) {
    throw new TypeError(path + " has unterminated strings or unbalanced delimiters");
  }
}

/**
 * Validate a caller-supplied object graph without invoking getters or
 * recursively traversing the JavaScript call stack.
 */
export function assertSafeJSONInput(
  input: unknown,
  path = "MUID JSON",
): asserts input is Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new TypeError(path + " must be a plain JSON object");
  }

  type Frame = {
    value: unknown;
    depth: number;
    path: string;
    exit?: boolean;
  };
  const stack: Frame[] = [{ value: input, depth: 0, path }];
  const active = new WeakSet<object>();
  let nodes = 0;
  let estimatedBytes = 2;

  const addBytes = (amount: number, itemPath: string) => {
    estimatedBytes += amount;
    if (estimatedBytes > MAX_MUID_JSON_BYTES) {
      throw new TypeError(
        path + " exceeds the maximum supported size of " +
          MAX_MUID_JSON_BYTES + " bytes (at " + itemPath + ")",
      );
    }
  };

  while (stack.length > 0) {
    const frame = stack.pop()!;
    const value = frame.value;

    if (frame.exit) {
      active.delete(value as object);
      continue;
    }

    nodes++;
    if (nodes > MAX_MUID_JSON_NODES) {
      throw new TypeError(
        path + " exceeds the maximum supported node count of " +
          MAX_MUID_JSON_NODES,
      );
    }
    if (frame.depth > MAX_MUID_JSON_DEPTH) {
      throw new TypeError(
        path + " exceeds the maximum supported nesting depth of " +
          MAX_MUID_JSON_DEPTH + " at " + frame.path,
      );
    }

    if (value === null || typeof value === "boolean" || value === undefined) {
      addBytes(8, frame.path);
      continue;
    }
    if (typeof value === "string") {
      addBytes(utf8Length(value, frame.path) + 2, frame.path);
      continue;
    }
    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        throw new TypeError(frame.path + " must not contain a non-finite number");
      }
      addBytes(16, frame.path);
      continue;
    }
    if (typeof value !== "object") {
      throw new TypeError(frame.path + " contains a non-JSON value");
    }

    const objectValue = value as object;
    if (active.has(objectValue)) {
      throw new TypeError(frame.path + " contains a cyclic object reference");
    }
    active.add(objectValue);
    stack.push({ value, depth: frame.depth, path: frame.path, exit: true });

    let prototype: object | null;
    try {
      prototype = Object.getPrototypeOf(objectValue);
    } catch (error) {
      throw new TypeError(frame.path + " has an unreadable prototype", {
        cause: error,
      });
    }

    if (Array.isArray(value)) {
      if (prototype !== Array.prototype) {
        throw new TypeError(frame.path + " must use the standard Array prototype");
      }
      if (value.length > MAX_MUID_JSON_NODES) {
        throw new TypeError(frame.path + " exceeds the maximum array length");
      }

      const ownKeys = Reflect.ownKeys(value);
      if (ownKeys.some((key) => typeof key === "symbol")) {
        throw new TypeError(frame.path + " must not contain symbol properties");
      }
      const keys = Object.keys(value);
      if (
        keys.length !== value.length ||
        ownKeys.length !== value.length + 1 ||
        ownKeys[ownKeys.length - 1] !== "length"
      ) {
        throw new TypeError(frame.path + " must not be sparse or have extra properties");
      }
      addBytes(value.length * 2 + 2, frame.path);
      for (let i = value.length - 1; i >= 0; i--) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
        if (
          !descriptor ||
          !descriptor.enumerable ||
          !("value" in descriptor)
        ) {
          throw new TypeError(frame.path + "[" + i + "] must be a data property");
        }
        stack.push({
          value: descriptor.value,
          depth: frame.depth + 1,
          path: frame.path + "[" + i + "]",
        });
      }
      continue;
    }

    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError(frame.path + " must use a plain object prototype");
    }

    let ownKeys: PropertyKey[];
    try {
      ownKeys = Reflect.ownKeys(objectValue);
    } catch (error) {
      throw new TypeError(frame.path + " has unreadable properties", {
        cause: error,
      });
    }

    if (ownKeys.some((key) => typeof key === "symbol")) {
      throw new TypeError(frame.path + " must not contain symbol properties");
    }

    addBytes(ownKeys.length * 4 + 2, frame.path);
    for (let i = ownKeys.length - 1; i >= 0; i--) {
      const key = ownKeys[i] as string;
      if (key === "__proto__" || key === "prototype") {
        throw new TypeError(frame.path + " contains a forbidden property name");
      }
      addBytes(utf8Length(key, frame.path) + 4, frame.path);

      const descriptor = Object.getOwnPropertyDescriptor(objectValue, key);
      if (
        !descriptor ||
        !descriptor.enumerable ||
        !("value" in descriptor)
      ) {
        throw new TypeError(
          frame.path + "." + key + " must be an enumerable data property",
        );
      }
      stack.push({
        value: descriptor.value,
        depth: frame.depth + 1,
        path: frame.path + "." + key,
      });
    }
  }
}

/** Decode a canonical, bounded Base64-encoded UTF-8 JSON document. */
export function decodeCanonicalBase64JSON(
  value: unknown,
  path = "MUID Base64 JSON",
  maxBytes = MAX_MUID_JSON_BYTES,
): unknown {
  const maxEncodedChars = Math.ceil(maxBytes / 3) * 4;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxEncodedChars ||
    !BASE64_PATTERN.test(value)
  ) {
    throw new TypeError(
      path + " exceeds the maximum supported encoded size or is not canonical Base64",
    );
  }

  let binary: string;
  try {
    binary = atob(value);
  } catch (error) {
    throw new TypeError(path + " is not valid Base64", { cause: error });
  }

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  // Round-trip canonicality also rejects alternate/non-padded encodings.
  let canonical = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    canonical += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(bytes.length, offset + chunkSize)),
    );
  }
  if (btoa(canonical) !== value) {
    throw new TypeError(path + " must use canonical padded Base64");
  }
  if (bytes.byteLength > maxBytes) {
    throw new TypeError(
      path + " exceeds the maximum supported decoded size of " +
        MAX_MUID_JSON_BYTES + " bytes",
    );
  }

  let source: string;
  try {
    source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) {
    throw new TypeError(path + " does not contain valid UTF-8", {
      cause: error,
    });
  }

  assertSafeJSONString(source, path, maxBytes);
  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
  } catch (error) {
    throw new TypeError(path + " does not contain valid JSON", {
      cause: error,
    });
  }
  assertSafeJSONInput(parsed, path);
  return parsed;
}
