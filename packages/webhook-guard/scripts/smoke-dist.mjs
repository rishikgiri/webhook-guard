// Loads the built package through its public "exports" (self-reference) in
// both module systems and checks basic behaviour. Run after `pnpm build`.
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const cjs = require("@rkgiri/webhook-guard");
const esm = await import("@rkgiri/webhook-guard");

const expectedExports = [
  "DEFAULT_TOLERANCE_SECONDS",
  "WebhookError",
  "WebhookVerificationError",
  "assertHmacSha256",
  "assertTimestampedHmac",
  "isWebhookVerificationError",
  "verifyHmacSha256",
  "verifyTimestampedHmac"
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
    valid: true,
    secretIndex: 0
  });
  const ts = String(Math.floor(Date.now() / 1000));
  const tsSig = createHmac("sha256", secret).update(`${ts}.${body}`).digest("hex");
  assert.equal(
    mod.verifyTimestampedHmac({ rawBody: body, signature: tsSig, secret, timestamp: ts })
      .valid,
    true
  );
  assert.throws(
    () => mod.assertHmacSha256({ rawBody: "tampered", signature, secret }),
    (error) => error instanceof mod.WebhookVerificationError
  );
  console.log(`${label}: ok`);
}
