// Type-only consumer check against the built ESM declarations (dist/index.d.ts).
import {
  assertHmacSha256,
  assertTimestampedHmac,
  verifyTimestampedHmac,
  DEFAULT_TOLERANCE_SECONDS,
  type VerifyTimestampedHmacOptions,
  type SignatureEncoding,
  isWebhookVerificationError,
  verifyHmacSha256,
  WebhookError,
  WebhookVerificationError,
  type VerifyFailureReason,
  type VerifyHmacOptions,
  type VerifyResult,
  type WebhookErrorCode
} from "@rkgiri/webhook-guard";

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

const encoding: SignatureEncoding = "base64";
const tsOptions: VerifyTimestampedHmacOptions = {
  rawBody: "x",
  signature: "",
  secret: ["new", "old"],
  timestamp: 1_700_000_000,
  encoding,
  prefix: "v1=",
  toleranceSeconds: DEFAULT_TOLERANCE_SECONDS,
  now: () => 0
};
const tsResult = verifyTimestampedHmac(tsOptions);
if (tsResult.valid) {
  const index: number = tsResult.secretIndex;
  void index;
}
const { secretIndex }: { secretIndex: number } = assertTimestampedHmac(tsOptions);
void secretIndex;
// @ts-expect-error encoding is a closed union
void verifyHmacSha256({ rawBody: "x", signature: "", secret: "", encoding: "latin1" });
