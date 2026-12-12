export { verifyHmacSha256, assertHmacSha256 } from "./crypto/hmac.js";
export {
  verifyTimestampedHmac,
  assertTimestampedHmac,
  DEFAULT_TOLERANCE_SECONDS
} from "./crypto/timestamped.js";

export {
  WebhookError,
  WebhookVerificationError,
  isWebhookVerificationError
} from "./errors/webhook-error.js";
export type { WebhookErrorCode } from "./errors/webhook-error.js";

export type {
  SecretInput,
  SignatureEncoding,
  SignatureOptions,
  VerifyHmacOptions,
  VerifyTimestampedHmacOptions,
  VerifyResult,
  VerifyFailureReason
} from "./types/index.js";
