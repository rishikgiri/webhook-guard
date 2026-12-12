import { WebhookVerificationError } from "../errors/webhook-error.js";
import type { VerifyHmacOptions, VerifyResult } from "../types/index.js";
import {
  assertSignatureConfig,
  decodeSignature,
  isBody,
  matchSecrets,
  normalizeSecrets
} from "./signature.js";

/**
 * Verifies an HMAC-SHA256 signature computed over the raw request body.
 *
 * - Computes `HMAC-SHA256(secret, rawBody)` with `node:crypto`.
 * - Compares digests with `crypto.timingSafeEqual`.
 * - Accepts hex (default) or base64, with an optional required prefix.
 * - Accepts several secrets for rotation.
 * - Never throws for bad request input; returns `{ valid: false, reason }`.
 *   Throws `TypeError` only for invalid configuration (`encoding`, `prefix`).
 *
 * This verifier has no replay protection. Prefer `verifyTimestampedHmac`
 * when the sender signs a timestamp.
 */
export function verifyHmacSha256(options: VerifyHmacOptions): VerifyResult {
  assertSignatureConfig(options);
  const { rawBody, signature, secret, encoding = "hex", prefix } = options;

  const secrets = normalizeSecrets(secret);
  if (secrets === null) return { valid: false, reason: "MISSING_SECRET" };

  const received = decodeSignature(signature, encoding, prefix);
  if (!Buffer.isBuffer(received)) return received;

  if (!isBody(rawBody)) return { valid: false, reason: "INVALID_BODY" };

  return matchSecrets([rawBody], received, secrets);
}

/**
 * Same checks as `verifyHmacSha256`, but throws a `WebhookVerificationError`
 * on failure. Returns the index of the matching secret.
 */
export function assertHmacSha256(options: VerifyHmacOptions): { secretIndex: number } {
  const result = verifyHmacSha256(options);
  if (!result.valid) throw new WebhookVerificationError(result.reason);
  return { secretIndex: result.secretIndex };
}
