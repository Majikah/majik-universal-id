/** Public MUID protocol V2 domain and binary-artifact APIs. */
export {
  MajikUniversalIDV2,
  MajikUniversalIDV2 as MajikUniversalID,
} from "./majik-universal-id.js";
export type {
  CreateUniversalIDV2Options,
  MUIDSignatureProfile,
  MajikUniversalIDV2JSON,
  MajikUniversalIDV2CompactJSON,
  MajikUniversalIDV2Bundle,
  RotateKeyWithSignerV2Options,
} from "./majik-universal-id.js";
export {
  MajikUniversalIDMUIDV2,
  MajikUniversalIDMUIDV2 as MajikUniversalIDMUID,
} from "./majik-universal-id-muid.js";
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
  MUIDV2PrivateInfoCBOR,
} from "./types.js";
