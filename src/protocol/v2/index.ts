/** Public MUID protocol V2 artifact API and wire-contract types. */
export { MajikUniversalIDMUIDV2 } from "./majik-universal-id-muid.js";
export type { MUIDV2FileLike } from "./majik-universal-id-muid.js";
export { buildMUIDV2IdentityTranscript } from "./cbor-wire.js";
export {
  MUID_V2_CONTAINER_VERSION,
  MUID_V2_PAYLOAD_VERSION,
  MUID_V2_KEY_SET_VERSION,
  MUID_V2_HEADER_LENGTH,
  MUID_V2_MEDIA_TYPE,
  MUID_V2_FILE_EXTENSION,
  MAX_MUID_V2_PAYLOAD_BYTES,
  MAX_MUID_V2_FILE_BYTES,
} from "./constants.js";
export type {
  MajikUniversalIDMUIDV2JSON,
  MajikUniversalIDMUIDV2CBOR,
  MUIDV2IdentityInput,
  MUIDV2SigningKeyJSON,
  MUIDV2PublicKeyEntryJSON,
  MUIDV2PublicKey,
} from "./types.js";
