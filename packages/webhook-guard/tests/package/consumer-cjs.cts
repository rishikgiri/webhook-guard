// Type-only consumer check against the built CommonJS declarations (dist/index.d.cts).
import webhookGuard = require("@rkgiri/webhook-guard");

const result: webhookGuard.VerifyResult = webhookGuard.verifyHmacSha256({
  rawBody: "x",
  signature: "",
  secret: ""
});
void result;

const error: webhookGuard.WebhookError = new webhookGuard.WebhookVerificationError(
  "MISSING_SECRET"
);
void error;
