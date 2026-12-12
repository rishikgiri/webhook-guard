# webhook-guard

[![npm](https://img.shields.io/npm/v/@rkgiri/webhook-guard.svg)](https://www.npmjs.com/package/@rkgiri/webhook-guard)
[![CI](https://github.com/rishikgiri/webhook-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/rishikgiri/webhook-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/rishikgiri/webhook-guard/blob/main/LICENSE)
[![Docs](https://img.shields.io/badge/docs-online-brightgreen.svg)](https://webhook-guard.rishikeshkumar7301.workers.dev)

Secure webhook signature verification for Node.js.

**Documentation:** https://webhook-guard.rishikeshkumar7301.workers.dev

> **Status:** early development (`0.1.0`). webhook-guard verifies two
> generic HMAC-SHA256 schemes: `HMAC(body)` and `HMAC(timestamp + "." + body)`.
> It is **not** a drop-in verifier for any specific provider; check that your
> sender's scheme matches. Provider adapters are on the roadmap.

- Built only on `node:crypto`: zero runtime dependencies
- Constant-time comparison with `crypto.timingSafeEqual`
- Verifies the exact raw request bytes (`string`, `Buffer` or `Uint8Array`)
- Replay protection with signed timestamps and a tolerance window
- Secret rotation, hex or base64 signatures, optional `sha256=`-style prefix
- Typed results and errors; error messages never contain secrets
- ESM and CommonJS builds with TypeScript declarations

## Install

Requires Node.js 22 or newer.

```sh
npm install @rkgiri/webhook-guard
# or
pnpm add @rkgiri/webhook-guard
```

## Usage

### Check and branch on the result

```ts
import { verifyHmacSha256 } from "@rkgiri/webhook-guard";

const result = verifyHmacSha256({
  rawBody, // exact bytes received: string, Buffer or Uint8Array
  signature, // hex-encoded HMAC-SHA256 (64 characters)
  secret: process.env.WEBHOOK_SECRET!
});

if (!result.valid) {
  console.warn("Rejected webhook:", result.reason); // safe to log
  return respond(401);
}
```

Verifiers never throw for bad request input. They throw `TypeError` or
`RangeError` only for invalid configuration, such as an unknown `encoding`.

### Replay protection (signed timestamps)

If the sender signs `` `${timestamp}.${body}` ``, use `verifyTimestampedHmac`.
Requests outside the tolerance window are rejected:

```ts
import { verifyTimestampedHmac } from "@rkgiri/webhook-guard";

const result = verifyTimestampedHmac({
  rawBody,
  signature,
  timestamp, // Unix seconds, as received
  secret: process.env.WEBHOOK_SECRET!,
  toleranceSeconds: 300 // default
});
```

### Secret rotation and signature formats

```ts
verifyHmacSha256({
  rawBody,
  signature, // e.g. "sha256=3q2+7w...="
  secret: [process.env.NEW_SECRET!, process.env.OLD_SECRET!],
  encoding: "base64", // default "hex"
  prefix: "sha256=" // required when set
});
// -> { valid: true, secretIndex: 1 } when the old secret matched
```

All secrets are checked on every request, so timing doesn't reveal which
one matched.

### Throw on failure

```ts
import { assertHmacSha256, isWebhookVerificationError } from "@rkgiri/webhook-guard";

try {
  assertHmacSha256({ rawBody, signature, secret });
} catch (error) {
  if (isWebhookVerificationError(error)) {
    console.warn("Rejected webhook:", error.reason); // safe to log
    return respond(401);
  }
  throw error;
}
```

`WebhookVerificationError` extends `WebhookError` and has `code` and
`reason` properties. Its message is a fixed string that never includes the
secret, signature or body.

### Express

Use `express.raw()` on the webhook route so the handler gets the bytes that
were signed:

```ts
import express from "express";
import { verifyHmacSha256 } from "@rkgiri/webhook-guard";

const app = express();

app.post("/webhooks", express.raw({ type: "application/json" }), (req, res) => {
  const result = verifyHmacSha256({
    rawBody: req.body,
    signature: req.get("x-signature") ?? "",
    secret: process.env.WEBHOOK_SECRET!
  });

  if (!result.valid) {
    res.sendStatus(401);
    return;
  }

  const event = JSON.parse(req.body.toString("utf8"));
  // handle event...
  res.sendStatus(200);
});
```

The header name (`x-signature` above) depends on who sends the webhook.

## Security notes

- **Verify raw bytes.** Parsing JSON and re-serializing it changes the bytes,
  so the signature will not match. Read the raw body first.
- **Replays.** `verifyHmacSha256` has no replay protection. Use
  `verifyTimestampedHmac` when the sender signs a timestamp. Even then, a
  request can be replayed inside the window: record event IDs if that matters.
- **Exact format.** Prefix, encoding and signed payload must match the
  sender's scheme exactly, or verification fails.
- **Don't echo `reason` to callers.** Log it server-side; respond with a
  plain `401`.

## API

| Export                       | Description                                             |
| ---------------------------- | ------------------------------------------------------- |
| `verifyHmacSha256(options)`  | Returns `{ valid: true }` or `{ valid: false, reason }` |
| `assertHmacSha256(options)`  | Throws `WebhookVerificationError` on failure            |
| `WebhookError`               | Base error class with a `code`                          |
| `WebhookVerificationError`   | Verification failure with a `reason`                    |
| `isWebhookVerificationError` | Type guard that works across ESM/CJS copies             |

Types: `VerifyHmacOptions`, `VerifyTimestampedHmacOptions`,
`SignatureOptions`, `SignatureEncoding`, `SecretInput`, `VerifyResult`,
`VerifyFailureReason`, `WebhookErrorCode`.

## Repository layout

| Path                     | Description                      |
| ------------------------ | -------------------------------- |
| `packages/webhook-guard` | The npm package                  |
| `packages/docs`          | VitePress documentation website  |
| `.github/workflows`      | CI (Node 22, 24) and npm release |

## Development

```sh
pnpm install
pnpm build
pnpm test
pnpm typecheck
pnpm lint
pnpm check:package   # after build: exports, declarations, package contents
pnpm docs:dev
```

See [CONTRIBUTING.md](https://github.com/rishikgiri/webhook-guard/blob/main/CONTRIBUTING.md).

## License

[MIT](https://github.com/rishikgiri/webhook-guard/blob/main/LICENSE)
