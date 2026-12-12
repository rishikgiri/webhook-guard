// Type-only consumer check against the built ESM declarations (dist/index.d.ts).
import {
  assertHmacSha256,
  isWebhookVerificationError,
  verifyHmacSha256,
  WebhookError,
  WebhookVerificationError,
  type VerifyFailureReason,
  type VerifyHmacOptions,
  type VerifyResult,
  type WebhookErrorCode
} from "webhook-guard";

const options: VerifyHmacOptions = {
  rawBody: new Uint8Array([120]),
  signature: "",
  secret: ""
};
const result: VerifyResult = verifyHmacSha256(options);
if (!result.valid) {
  const reason: VerifyFailureReason = result.reason;
  const code: WebhookErrorCode = reason;
  void code;
}
// @ts-expect-error a valid result has no reason
void (result.valid && result.reason);

try {
  assertHmacSha256(options);
} catch (error) {
  if (isWebhookVerificationError(error)) {
    const r: VerifyFailureReason = error.reason;
    void r;
  }
}

const base: WebhookError = new WebhookVerificationError("SIGNATURE_MISMATCH");
void base;
