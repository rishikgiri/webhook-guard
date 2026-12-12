export interface VerifyHmacOptions {
  /**
   * The exact raw request body as received. Never pass parsed and
   * re-serialized JSON: any byte difference invalidates the signature.
   * Node.js `Buffer` is accepted (it is a `Uint8Array`); strings are
   * encoded as UTF-8.
   */
  rawBody: string | Uint8Array;
  /** The hex-encoded HMAC-SHA256 signature (64 characters) received with the request. */
  signature: string;
  /** The shared webhook signing secret. */
  secret: string;
}

/** Why a verification failed. Safe to log; never contains secret or signature values. */
export type VerifyFailureReason =
  | "MISSING_SECRET"
  | "MISSING_SIGNATURE"
  | "MALFORMED_SIGNATURE"
  | "INVALID_BODY"
  | "SIGNATURE_MISMATCH";

export type VerifyResult =
  { valid: true } | { valid: false; reason: VerifyFailureReason };
