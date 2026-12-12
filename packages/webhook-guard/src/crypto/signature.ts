import { createHmac, timingSafeEqual } from "node:crypto";
import type {
  SecretInput,
  SignatureEncoding,
  SignatureOptions,
  VerifyFailureReason,
  VerifyResult
} from "../types/index.js";

const SHA256_BYTES = 32;
const HEX_SHA256 = /^[0-9a-fA-F]{64}$/;
// 32 bytes -> 43 base64 chars + one "=" pad. The last char before the pad
// must have its low 2 bits zero (canonical encoding only).
const BASE64_SHA256 = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;

type Failure = { valid: false; reason: VerifyFailureReason };
const fail = (reason: VerifyFailureReason): Failure => ({ valid: false, reason });

/**
 * Validates configuration (not request input). Misconfiguration is a
 * programmer error, so it throws instead of failing every request silently.
 */
export function assertSignatureConfig(options: SignatureOptions): void {
  const { encoding, prefix } = options;
  if (encoding !== undefined && encoding !== "hex" && encoding !== "base64") {
    throw new TypeError('webhook-guard: "encoding" must be "hex" or "base64"');
  }
  if (prefix !== undefined && (typeof prefix !== "string" || prefix.length === 0)) {
    throw new TypeError('webhook-guard: "prefix" must be a non-empty string');
  }
}

/** Returns the secrets to try, or `null` if any is missing or empty. */
export function normalizeSecrets(secret: SecretInput): string[] | null {
  const list: unknown[] = Array.isArray(secret) ? [...secret] : [secret];
  if (list.length === 0) return null;
  for (const item of list) {
    if (typeof item !== "string" || item.length === 0) return null;
  }
  return list as string[];
}

/** Decodes a signature into its 32 digest bytes, or returns a failure. */
export function decodeSignature(
  signature: unknown,
  encoding: SignatureEncoding,
  prefix: string | undefined
): Buffer | Failure {
  if (typeof signature !== "string" || signature.length === 0) {
    return fail("MISSING_SIGNATURE");
  }

  let value = signature;
  if (prefix !== undefined) {
    if (!value.startsWith(prefix)) return fail("MALFORMED_SIGNATURE");
    value = value.slice(prefix.length);
  }

  const pattern = encoding === "base64" ? BASE64_SHA256 : HEX_SHA256;
  if (!pattern.test(value)) return fail("MALFORMED_SIGNATURE");

  const bytes = Buffer.from(value, encoding);
  // Guaranteed by the patterns; kept because timingSafeEqual throws on
  // length mismatch.
  if (bytes.length !== SHA256_BYTES) return fail("MALFORMED_SIGNATURE");
  return bytes;
}

export function isBody(value: unknown): value is string | Uint8Array {
  return typeof value === "string" || value instanceof Uint8Array;
}

/**
 * Computes HMAC-SHA256 over the concatenated parts for every secret and
 * compares each in constant time. All secrets are always checked.
 */
export function matchSecrets(
  parts: ReadonlyArray<string | Uint8Array>,
  received: Buffer,
  secrets: readonly string[]
): VerifyResult {
  let matched = -1;
  for (let i = 0; i < secrets.length; i++) {
    const hmac = createHmac("sha256", secrets[i] as string);
    for (const part of parts) hmac.update(part);
    const expected = hmac.digest();
    if (timingSafeEqual(expected, received) && matched === -1) {
      matched = i;
    }
  }
  return matched === -1
    ? fail("SIGNATURE_MISMATCH")
    : { valid: true, secretIndex: matched };
}
