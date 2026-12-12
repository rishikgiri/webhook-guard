import { WebhookVerificationError } from "../errors/webhook-error.js";
import type { VerifyResult, VerifyTimestampedHmacOptions } from "../types/index.js";
import {
  assertSignatureConfig,
  decodeSignature,
  isBody,
  matchSecrets,
  normalizeSecrets
} from "./signature.js";

export const DEFAULT_TOLERANCE_SECONDS = 300;
const TIMESTAMP_PATTERN = /^[0-9]{1,12}$/;

function assertTimestampConfig(options: VerifyTimestampedHmacOptions): void {
  const { toleranceSeconds, now } = options;
  if (
    toleranceSeconds !== undefined &&
    (typeof toleranceSeconds !== "number" ||
      !Number.isFinite(toleranceSeconds) ||
      toleranceSeconds < 0)
  ) {
    throw new RangeError(
      'webhook-guard: "toleranceSeconds" must be a finite number >= 0'
    );
  }
  if (now !== undefined && typeof now !== "function") {
    throw new TypeError('webhook-guard: "now" must be a function');
  }
}

/**
 * Verifies an HMAC-SHA256 signature over `${timestamp}.${rawBody}` and
 * rejects timestamps outside the tolerance window, which limits replays.
 *
 * - `timestamp` is Unix time in **seconds** (digits only).
 * - The signed payload is the timestamp string exactly as received, a `.`,
 *   then the raw body bytes.
 * - Supports secret rotation, hex/base64 and an optional prefix, like
 *   `verifyHmacSha256`.
 *
 * A tolerance window narrows, but does not eliminate, replays: also record
 * processed event IDs if duplicates matter.
 */
export function verifyTimestampedHmac(
  options: VerifyTimestampedHmacOptions
): VerifyResult {
  assertSignatureConfig(options);
  assertTimestampConfig(options);
  const {
    rawBody,
    signature,
    secret,
    timestamp,
    encoding = "hex",
    prefix,
    toleranceSeconds = DEFAULT_TOLERANCE_SECONDS,
    now = Date.now
  } = options;

  const secrets = normalizeSecrets(secret);
  if (secrets === null) return { valid: false, reason: "MISSING_SECRET" };

  const received = decodeSignature(signature, encoding, prefix);
  if (!Buffer.isBuffer(received)) return received;

  if (timestamp === undefined || timestamp === null || timestamp === "") {
    return { valid: false, reason: "MISSING_TIMESTAMP" };
  }

  // Keep the exact received string: it is part of the signed payload.
  const timestampText =
    typeof timestamp === "number" && Number.isSafeInteger(timestamp) && timestamp >= 0
      ? String(timestamp)
      : timestamp;
  if (typeof timestampText !== "string" || !TIMESTAMP_PATTERN.test(timestampText)) {
    return { valid: false, reason: "MALFORMED_TIMESTAMP" };
  }

  const nowSeconds = Math.floor(now() / 1000);
  const age = nowSeconds - Number(timestampText);
  if (age > toleranceSeconds) return { valid: false, reason: "TIMESTAMP_TOO_OLD" };
  if (-age > toleranceSeconds) return { valid: false, reason: "TIMESTAMP_IN_FUTURE" };

  if (!isBody(rawBody)) return { valid: false, reason: "INVALID_BODY" };

  return matchSecrets([timestampText, ".", rawBody], received, secrets);
}

/**
 * Same checks as `verifyTimestampedHmac`, but throws a
 * `WebhookVerificationError` on failure.
 */
export function assertTimestampedHmac(options: VerifyTimestampedHmacOptions): {
  secretIndex: number;
} {
  const result = verifyTimestampedHmac(options);
  if (!result.valid) throw new WebhookVerificationError(result.reason);
  return { secretIndex: result.secretIndex };
}
