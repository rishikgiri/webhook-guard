import { createHmac, timingSafeEqual } from "node:crypto";
import type { VerifyHmacOptions, VerifyResult } from "../types/index.js";

const HEX_SHA256 = /^[a-fA-F0-9]{64}$/;

/**
 * Verifies a hex-encoded HMAC-SHA256 signature over the raw request body
 * using a constant-time comparison.
 *
 * This is a generic verifier. Providers that sign a timestamp, use a
 * prefix such as `sha256=`, or encode in base64 need their own adapter.
 */
export function verifyHmacSha256(options: VerifyHmacOptions): VerifyResult {
  const { rawBody, signature, secret } = options;

  if (typeof secret !== "string" || secret.length === 0) {
    return { valid: false };
  }

  if (typeof signature !== "string" || !HEX_SHA256.test(signature)) {
    return { valid: false };
  }

  if (typeof rawBody !== "string" && !(rawBody instanceof Uint8Array)) {
    return { valid: false };
  }

  const expected = createHmac("sha256", secret).update(rawBody).digest();
  const received = Buffer.from(signature, "hex");

  if (received.length !== expected.length) {
    return { valid: false };
  }

  return { valid: timingSafeEqual(expected, received) };
}
