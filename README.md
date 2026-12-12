# webhook-guard

Secure webhook signature verification for Node.js.

> **Status:** early development (`0.1.0`). This release provides a generic
> HMAC-SHA256 (hex) verifier. It is **not** a drop-in verifier for any
> specific provider. Timestamp-aware (replay-resistant) verification and
> provider adapters are on the roadmap.

- Built only on `node:crypto`: zero runtime dependencies
- Constant-time comparison with `crypto.timingSafeEqual`
- Verifies the exact raw request bytes (`string`, `Buffer` or `Uint8Array`)
- Typed results and errors; error messages never contain secrets
- ESM and CommonJS builds with TypeScript declarations

## Install

Requires Node.js 22 or newer.

```sh
npm install webhook-guard
# or
pnpm add webhook-guard
```

## Usage

### Check and branch on the result

```ts
import { verifyHmacSha256 } from "webhook-guard";

const result = verifyHmacSha256({
  rawBody, // exact bytes received: string, Buffer or Uint8Array
  signature, // hex-encoded HMAC-SHA256 (64 characters)
  secret: process.env.WEBHOOK_SECRET!
});

if (!result.valid) {
  // result.reason is one of:
  // "MISSING_SECRET" | "MISSING_SIGNATURE" | "MALFORMED_SIGNATURE"
  // | "INVALID_BODY" | "SIGNATURE_MISMATCH"
  return respond(401);
}
```

`verifyHmacSha256` never throws for bad input.

### Throw on failure

```ts
import { assertHmacSha256, isWebhookVerificationError } from "webhook-guard";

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
import { verifyHmacSha256 } from "webhook-guard";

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
- **No replay protection yet.** A captured, validly signed request can be
  replayed. Track event IDs, or wait for timestamp-aware verification.
- **Signature format.** Only a bare 64-character hex digest of the body is
  accepted. Prefixed (`sha256=...`), base64 or timestamp-signed schemes are
  rejected as `MALFORMED_SIGNATURE` or `SIGNATURE_MISMATCH`.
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

Types: `VerifyHmacOptions`, `VerifyResult`, `VerifyFailureReason`,
`WebhookErrorCode`.

## Repository layout

| Path                     | Description                     |
| ------------------------ | ------------------------------- |
| `packages/webhook-guard` | The npm package                 |
| `packages/docs`          | VitePress documentation website |
| `.github/workflows`      | CI (Node 22 and 24)             |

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

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
