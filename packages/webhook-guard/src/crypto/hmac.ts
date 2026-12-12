import { createHmac, timingSafeEqual } from "node:crypto";
import { WebhookVerificationError } from "../errors/webhook-error.js";
import type { VerifyHmacOptions, VerifyResult } from "../types/index.js";

const HEX_SHA256 = /^[0-9a-fA-F]{64}$/;
const SHA256_BYTES = 32;

/**
 * Verifies a hex-encoded HMAC-SHA256 signature over the raw request body.
 *
 * - Computes `HMAC-SHA256(secret, rawBody)` with `node:crypto`.
 * - Compares digests with `crypto.timingSafeEqual`.
 * - Rejects anything that is not exactly 64 hex characters.
 * - Never throws for bad input; returns `{ valid: false, reason }`.
 *
 * This is a generic verifier, not a provider-specific one. Schemes that sign
 * a timestamp, prefix the signature (for example `sha256=`) or use base64
 * are not supported by this function.
 */
export function verifyHmacSha256(options: VerifyHmacOptions): VerifyResult {
  const { rawBody, signature, secret } = options;

  if (typeof secret !== "string" || secret.length === 0) {
    return { valid: false, reason: "MISSING_SECRET" };
  }

  if (typeof signature !== "string" || signature.length === 0) {
    return { valid: false, reason: "MISSING_SIGNATURE" };
  }

  if (!HEX_SHA256.test(signature)) {
    return { valid: false, reason: "MALFORMED_SIGNATURE" };
  }

  if (typeof rawBody !== "string" && !(rawBody instanceof Uint8Array)) {
    return { valid: false, reason: "INVALID_BODY" };
  }

  const expected = createHmac("sha256", secret).update(rawBody).digest();
  const received = Buffer.from(signature, "hex");

  // Guaranteed by the regex; kept as a guard because timingSafeEqual throws
  // on length mismatch.
  if (received.length !== SHA256_BYTES || expected.length !== SHA256_BYTES) {
    return { valid: false, reason: "MALFORMED_SIGNATURE" };
  }

  return timingSafeEqual(expected, received)
    ? { valid: true }
    : { valid: false, reason: "SIGNATURE_MISMATCH" };
}

/**
 * Same checks as `verifyHmacSha256`, but throws a `WebhookVerificationError`
 * on failure. The error carries a `reason` code and a fixed message that never
 * includes the secret, signature or body.
 */
export function assertHmacSha256(options: VerifyHmacOptions): void {
  const result = verifyHmacSha256(options);
  if (!result.valid) {
    throw new WebhookVerificationError(result.reason);
  }
}
