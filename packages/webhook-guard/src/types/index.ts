export interface VerifyHmacOptions {
  /** The exact raw request body bytes. Never pass re-serialized JSON. */
  rawBody: string | Buffer | Uint8Array;
  /** The hex-encoded HMAC-SHA256 signature received with the request. */
  signature: string;
  /** The shared webhook signing secret. */
  secret: string;
}

export interface VerifyResult {
  valid: boolean;
}
