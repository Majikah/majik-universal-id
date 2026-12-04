/**
 * MUID v1 binary-container and payload limits.
 * Container and payload versions are independent.
 */
export const MUID_MAGIC = [0x4d, 0x55, 0x49, 0x44] as const; // "MUID"
export const MUID_MAGIC_LENGTH = MUID_MAGIC.length;
export const MUID_CONTAINER_VERSION = 1 as const;
export const MUID_PAYLOAD_VERSION = 1 as const;
/** Version of the Majik Key namespaced key-set registry contract captured by MUID. */
export const MUID_KEY_SET_VERSION = 1 as const;
export const MUID_RESERVED_FLAGS = 0 as const;

/** [magic(4)][container-version(1)][reserved(1)][payload-length(4, BE)][CBOR] */
export const MUID_HEADER_LENGTH = MUID_MAGIC_LENGTH + 1 + 1 + 4; // 10

export const MUID_MEDIA_TYPE = "application/vnd.majikah.muid" as const;
export const MUID_FILE_EXTENSION = ".muid" as const;

export const MAX_MUID_PAYLOAD_BYTES = 16 * 1024 * 1024;
export const MAX_MUID_FILE_BYTES = MUID_HEADER_LENGTH + MAX_MUID_PAYLOAD_BYTES;
export const MAX_MUID_KEYS = 64;
export const MAX_MUID_KEY_ID_CHARS = 128;
export const MAX_MUID_PUBLIC_KEY_BYTES = 16 * 1024;
export const MAX_MUID_ENVELOPE_RECIPIENTS = 128;
export const MAX_MUID_CIPHERTEXT_BYTES = 16 * 1024 * 1024;

export const MUID_FINGERPRINT_BYTES = 32;
export const MUID_X25519_PUBLIC_KEY_BYTES = 32;
export const MUID_ED25519_PUBLIC_KEY_BYTES = 32;
export const MUID_ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
export const MUID_ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const MUID_ED25519_SIGNATURE_BYTES = 64;
export const MUID_ML_DSA_87_SIGNATURE_BYTES = 4627;
export const MUID_SHA256_BYTES = 32;
export const MUID_ENVELOPE_IV_BYTES = 12;
export const MUID_ML_KEM_768_CIPHERTEXT_BYTES = 1088;
export const MUID_ENCRYPTED_AES_KEY_BYTES = 32;
export const MUID_AES_GCM_TAG_BYTES = 16;

/** Maximum UTF-8 JSON compatibility input accepted by fromJSON/fromBase64. */
export const MAX_MUID_JSON_BYTES = 24 * 1024 * 1024;
/** Maximum object-graph depth accepted for untrusted JSON input. */
export const MAX_MUID_JSON_DEPTH = 32;
/** Maximum visited JSON values accepted before schema validation. */
export const MAX_MUID_JSON_NODES = 100_000;
/** Maximum CBOR nesting depth accepted by the MUID preflight scanner. */
export const MAX_MUID_CBOR_DEPTH = 32;
/** Maximum CBOR data items accepted in one payload. */
export const MAX_MUID_CBOR_ITEMS = 100_000;
/** Maximum size of the legacy identity's serialized Majik Signature JSON. */
export const MAX_MUID_IDENTITY_SIGNATURE_BYTES = 64 * 1024;
/** Maximum length of identity and user coordinate fields. */
export const MAX_MUID_IDENTITY_FIELD_CHARS = 256;
/** Maximum length of advisory content-type metadata. */
export const MAX_MUID_CONTENT_TYPE_CHARS = 1024;
/** Maximum length of identity signature timestamp strings. */
export const MAX_MUID_TIMESTAMP_CHARS = 64;
