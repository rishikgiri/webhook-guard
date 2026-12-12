// Loads the built package through its public "exports" (self-reference) in
// both module systems and checks basic behaviour. Run after `pnpm build`.
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const cjs = require("webhook-guard");
const esm = await import("webhook-guard");

const expectedExports = [
  "WebhookError",
  "WebhookVerificationError",
  "assertHmacSha256",
  "isWebhookVerificationError",
  "verifyHmacSha256"
];

const secret = "smoke-secret";
const body = '{"ok":true}';
const signature = createHmac("sha256", secret).update(body).digest("hex");

for (const [label, mod] of [
  ["cjs", cjs],
  ["esm", esm]
]) {
  const names = Object.keys(mod)
    .filter((k) => k !== "default" && k !== "module.exports")
    .sort();
  assert.deepEqual(names, expectedExports, `${label} exports`);
  assert.deepEqual(mod.verifyHmacSha256({ rawBody: body, signature, secret }), {
    valid: true
  });
  assert.throws(
    () => mod.assertHmacSha256({ rawBody: "tampered", signature, secret }),
    (error) => error instanceof mod.WebhookVerificationError
  );
  console.log(`${label}: ok`);
}
