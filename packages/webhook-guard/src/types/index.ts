/** How the signature bytes are encoded in the received header value. */
export type SignatureEncoding = "hex" | "base64";

/** One secret, or several during a rotation (any one may match). */
export type SecretInput = string | readonly string[];

/** Options shared by every HMAC-SHA256 verifier. */
export interface SignatureOptions {
  /**
   * The exact raw request body as received. Never pass parsed and
   * re-serialized JSON: any byte difference invalidates the signature.
   * Node.js `Buffer` is accepted (it is a `Uint8Array`); strings are
   * encoded as UTF-8.
   */
  rawBody: string | Uint8Array;
  /** The signature value received with the request. */
  signature: string;
  /**
   * The shared signing secret, or a list of secrets during rotation.
   * Every secret is checked, so timing does not reveal which one matched.
   */
  secret: SecretInput;
  /** Signature encoding. Default `"hex"`. */
  encoding?: SignatureEncoding;
  /**
   * A required literal prefix on the signature, such as `"sha256="`.
   * When set, signatures without it are rejected. Default: no prefix.
   */
  prefix?: string;
}

export type VerifyHmacOptions = SignatureOptions;

export interface VerifyTimestampedHmacOptions extends SignatureOptions {
  /** Unix timestamp in seconds, as sent with the request. */
  timestamp: string | number;
  /**
   * Maximum allowed age (and future skew) of the timestamp, in seconds.
   * Default `300` (5 minutes).
   */
  toleranceSeconds?: number;
  /** Current time in milliseconds. Default `Date.now`. Inject for tests. */
  now?: () => number;
}

/** Why a verification failed. Safe to log; never contains secret or signature values. */
export type VerifyFailureReason =
  | "MISSING_SECRET"
  | "MISSING_SIGNATURE"
  | "MALFORMED_SIGNATURE"
  | "INVALID_BODY"
  | "SIGNATURE_MISMATCH"
  | "MISSING_TIMESTAMP"
  | "MALFORMED_TIMESTAMP"
  | "TIMESTAMP_TOO_OLD"
  | "TIMESTAMP_IN_FUTURE";

export type VerifyResult =
  | {
      valid: true;
      /** Index of the matching secret (always `0` for a single secret). */
      secretIndex: number;
    }
  | { valid: false; reason: VerifyFailureReason };
