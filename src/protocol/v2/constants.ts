/**
 * MUID protocol V2 binary-container and payload limits.
 *
 * V2 uses a new container and payload version. It never reinterprets V1 data.
 */
export const MUID_V2_MAGIC = [0x4d, 0x55, 0x49, 0x44] as const; // "MUID"
export const MUID_V2_MAGIC_LENGTH = MUID_V2_MAGIC.length;
export const MUID_V2_CONTAINER_VERSION = 2 as const;
export const MUID_V2_PAYLOAD_VERSION = 2 as const;
export const MUID_V2_KEY_SET_VERSION = 2 as const;
export const MUID_V2_RESERVED_FLAGS = 0 as const;

/** [magic(4)][container-version(1)][flags(1)][payload-length(4, BE)][CBOR] */
export const MUID_V2_HEADER_LENGTH = 10;

export const MUID_V2_MEDIA_TYPE = "application/vnd.majikah.muid" as const;
export const MUID_V2_FILE_EXTENSION = ".muid" as const;

export const MAX_MUID_V2_PAYLOAD_BYTES = 16 * 1024 * 1024;
export const MAX_MUID_V2_FILE_BYTES =
  MUID_V2_HEADER_LENGTH + MAX_MUID_V2_PAYLOAD_BYTES;
export const MAX_MUID_V2_KEYS = 64;
export const MAX_MUID_V2_KEY_ID_CHARS = 128;
export const MAX_MUID_V2_PUBLIC_KEY_BYTES = 16 * 1024;
export const MAX_MUID_V2_SIGNATURE_BYTES = 2 * 1024 * 1024;
export const MAX_MUID_V2_ID_CHARS = 256;

export const MUID_V2_FINGERPRINT_BYTES = 32;
export const MUID_V2_X25519_PUBLIC_KEY_BYTES = 32;
