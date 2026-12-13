/**
 * MUID protocol V2 binary-container and payload limits.
 *
 * V2 uses a new container and payload version. It never reinterprets V1 data.
 */
export const MUID_V2_MAGIC = [0x4d, 0x55, 0x49, 0x44] as const; // "MUID"
/** Number of bytes in the MUID V2 magic identifier. */
export const MUID_V2_MAGIC_LENGTH = MUID_V2_MAGIC.length;
/** Container framing version byte used by protocol V2 artifacts. */
export const MUID_V2_CONTAINER_VERSION = 2 as const;
/** CBOR payload schema version used by protocol V2 artifacts. */
export const MUID_V2_PAYLOAD_VERSION = 2 as const;
/** Namespaced public-key registry schema version used by protocol V2. */
export const MUID_V2_KEY_SET_VERSION = 2 as const;
/** Reserved container flags; must remain zero in this protocol revision. */
export const MUID_V2_RESERVED_FLAGS = 0 as const;

/** [magic(4)][container-version(1)][flags(1)][payload-length(4, BE)][CBOR] */
export const MUID_V2_HEADER_LENGTH = 10;

/** IANA media type for MUID binary artifacts. */
export const MUID_V2_MEDIA_TYPE = "application/vnd.majikah.muid" as const;
/** File extension used for MUID binary artifacts. */
export const MUID_V2_FILE_EXTENSION = ".muid" as const;

/** Maximum permitted encoded CBOR payload size in bytes. */
export const MAX_MUID_V2_PAYLOAD_BYTES = 16 * 1024 * 1024;
/** Maximum permitted complete artifact size, including the fixed header. */
export const MAX_MUID_V2_FILE_BYTES =
  MUID_V2_HEADER_LENGTH + MAX_MUID_V2_PAYLOAD_BYTES;
/** Maximum number of public-key entries in a V2 identity registry. */
export const MAX_MUID_V2_KEYS = 64;
/** Maximum permitted length of a namespaced key identifier. */
export const MAX_MUID_V2_KEY_ID_CHARS = 128;
/** Maximum permitted raw public-key length for a registry entry. */
export const MAX_MUID_V2_PUBLIC_KEY_BYTES = 16 * 1024;
/** Maximum permitted encoded Majik Signature V2 record size. */
export const MAX_MUID_V2_SIGNATURE_BYTES = 2 * 1024 * 1024;
/** Maximum permitted character length for the identity identifier. */
export const MAX_MUID_V2_ID_CHARS = 256;

/** Required raw byte length of a Majik Key fingerprint. */
export const MUID_V2_FINGERPRINT_BYTES = 32;
/** Required raw byte length of the X25519 identity public key. */
export const MUID_V2_X25519_PUBLIC_KEY_BYTES = 32;
