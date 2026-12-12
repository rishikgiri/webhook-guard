# Quick Start

```ts
import { verifyHmacSha256 } from "@rkgiri/webhook-guard";

const result = verifyHmacSha256({
  rawBody: requestBody, // exact bytes received: string, Buffer or Uint8Array
  signature: receivedSignature, // hex-encoded HMAC-SHA256
  secret: process.env.WEBHOOK_SECRET!
});

if (!result.valid) {
  console.warn("Rejected webhook:", result.reason); // safe to log
  // Respond with 401 and stop processing.
}
```

::: warning Use the raw body
Verify the exact bytes you received. If a framework has already parsed the
body into JSON, re-serializing it will almost always produce different bytes
and the signature will not match. See the [Express example](/examples/express).
:::

Next: read [Signature Verification](/guide/signatures) to understand what
this verifier does and does not protect against.
