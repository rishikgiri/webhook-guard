import type { VerifyFailureReason } from "../types/index.js";

/** Stable, machine-readable error codes. */
export type WebhookErrorCode = VerifyFailureReason;

/**
 * Base class for errors thrown by webhook-guard.
 *
 * Messages are fixed strings: they never include secrets, signatures or
 * request bodies, so they are safe to log.
 */
export class WebhookError extends Error {
  readonly code: WebhookErrorCode;

  constructor(code: WebhookErrorCode, message: string) {
    super(message);
    this.name = "WebhookError";
    this.code = code;
  }
}

const VERIFICATION_MESSAGES: Record<VerifyFailureReason, string> = {
  MISSING_SECRET: "Webhook secret is missing or empty",
  MISSING_SIGNATURE: "Webhook signature is missing or empty",
  MALFORMED_SIGNATURE: "Webhook signature has an invalid format",
  INVALID_BODY: "Webhook body must be a string, Buffer or Uint8Array",
  SIGNATURE_MISMATCH: "Webhook signature does not match the request body",
  MISSING_TIMESTAMP: "Webhook timestamp is missing or empty",
  MALFORMED_TIMESTAMP: "Webhook timestamp is not a Unix time in seconds",
  TIMESTAMP_TOO_OLD: "Webhook timestamp is older than the allowed tolerance",
  TIMESTAMP_IN_FUTURE: "Webhook timestamp is too far in the future"
};

/** Thrown by the `assert*` verifiers when a signature cannot be verified. */
export class WebhookVerificationError extends WebhookError {
  readonly reason: VerifyFailureReason;

  constructor(reason: VerifyFailureReason) {
    super(reason, VERIFICATION_MESSAGES[reason]);
    this.name = "WebhookVerificationError";
    this.reason = reason;
  }
}

/**
 * Type guard that also works when ESM and CommonJS copies of this package
 * are loaded side by side (where `instanceof` would fail).
 */
export function isWebhookVerificationError(
  error: unknown
): error is WebhookVerificationError {
  if (error instanceof WebhookVerificationError) return true;
  if (typeof error !== "object" || error === null) return false;
  const candidate = error as { name?: unknown; reason?: unknown };
  return (
    candidate.name === "WebhookVerificationError" &&
    typeof candidate.reason === "string" &&
    Object.hasOwn(VERIFICATION_MESSAGES, candidate.reason)
  );
}
