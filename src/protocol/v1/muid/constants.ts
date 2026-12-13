/**
 * MUID v1 binary-container and payload limits.
 * Container and payload versions are independent.
 */
export const MUID_MAGIC = [0x4d, 0x55, 0x49, 0x44] as const; // "MUID"
/**
 * Length of the MUID magic prefix, in bytes.
 */
export const MUID_MAGIC_LENGTH = MUID_MAGIC.length;
/**
 * Current outer binary-container framing version.
 */
export const MUID_CONTAINER_VERSION = 1 as const;
/**
 * Current logical CBOR payload schema version.
 */
export const MUID_PAYLOAD_VERSION = 1 as const;
/** Version of the Majik Key namespaced key-set registry contract captured by MUID. */
export const MUID_KEY_SET_VERSION = 1 as const;
/**
 * Required value of the reserved container flags byte.
 */
export const MUID_RESERVED_FLAGS = 0 as const;

/** [magic(4)][container-version(1)][reserved(1)][payload-length(4, BE)][CBOR] */
export const MUID_HEADER_LENGTH = MUID_MAGIC_LENGTH + 1 + 1 + 4; // 10

/**
 * Registered media type used for MUID binary artifacts.
 */
export const MUID_MEDIA_TYPE = "application/vnd.majikah.muid" as const;
/**
 * Conventional file extension for MUID binary artifacts.
 */
export const MUID_FILE_EXTENSION = ".muid" as const;

/**
 * Maximum permitted CBOR payload size, in bytes.
 */
export const MAX_MUID_PAYLOAD_BYTES = 16 * 1024 * 1024;
/**
 * Maximum complete `.muid` file size, including its fixed header.
 */
export const MAX_MUID_FILE_BYTES = MUID_HEADER_LENGTH + MAX_MUID_PAYLOAD_BYTES;
/**
 * Maximum number of namespaced public-key entries accepted in one artifact.
 */
export const MAX_MUID_KEYS = 64;
/**
 * Maximum character length of a namespaced public-key identifier.
 */
export const MAX_MUID_KEY_ID_CHARS = 128;
/**
 * Maximum byte length of an individual public key.
 */
export const MAX_MUID_PUBLIC_KEY_BYTES = 16 * 1024;
/**
 * Maximum number of recipients accepted in a group envelope.
 */
export const MAX_MUID_ENVELOPE_RECIPIENTS = 128;
/**
 * Maximum encrypted ciphertext size accepted by the envelope adapter.
 */
export const MAX_MUID_CIPHERTEXT_BYTES = 16 * 1024 * 1024;

/**
 * Expected size of a raw SHA-256 key fingerprint.
 */
export const MUID_FINGERPRINT_BYTES = 32;
/**
 * Expected size of an X25519 public key.
 */
export const MUID_X25519_PUBLIC_KEY_BYTES = 32;
/**
 * Expected size of an Ed25519 public key.
 */
export const MUID_ED25519_PUBLIC_KEY_BYTES = 32;
/**
 * Expected size of an ML-KEM-768 public key.
 */
export const MUID_ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
/**
 * Expected size of an ML-DSA-87 public key.
 */
export const MUID_ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
/**
 * Expected size of an Ed25519 signature.
 */
export const MUID_ED25519_SIGNATURE_BYTES = 64;
/**
 * Expected size of an ML-DSA-87 signature.
 */
export const MUID_ML_DSA_87_SIGNATURE_BYTES = 4627;
/**
 * Expected size of a SHA-256 digest.
 */
export const MUID_SHA256_BYTES = 32;
/**
 * Expected size of the AES-GCM initialization vector.
 */
export const MUID_ENVELOPE_IV_BYTES = 12;
/**
 * Expected size of an ML-KEM-768 encapsulation ciphertext.
 */
export const MUID_ML_KEM_768_CIPHERTEXT_BYTES = 1088;
/**
 * Expected size of the wrapped AES key material.
 */
export const MUID_ENCRYPTED_AES_KEY_BYTES = 32;
/**
 * Expected size of the AES-GCM authentication tag.
 */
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
