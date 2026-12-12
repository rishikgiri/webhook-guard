# Replay Protection

A plain body signature proves who sent a request, but not **when**. Anyone
who captures a valid request can send it again later.

`verifyTimestampedHmac` fixes this when the sender signs a timestamp
together with the body:

```
signed payload = `${timestamp}.${rawBody}`
signature      = HMAC-SHA256(secret, signed payload)
```

```ts
import { verifyTimestampedHmac } from "@rkgiri/webhook-guard";

const result = verifyTimestampedHmac({
  rawBody: req.body, // raw Buffer
  signature: req.get("x-signature") ?? "",
  timestamp: req.get("x-timestamp") ?? "",
  secret: process.env.WEBHOOK_SECRET!,
  toleranceSeconds: 300 // default: 5 minutes
});

if (!result.valid) {
  // TIMESTAMP_TOO_OLD, TIMESTAMP_IN_FUTURE, SIGNATURE_MISMATCH, ...
  return res.sendStatus(401);
}
```

## Rules

- `timestamp` is Unix time in **seconds**, digits only (up to 12). Millisecond
  values are rejected as `MALFORMED_TIMESTAMP`.
- The timestamp string is signed **exactly as received**, so it can't be
  swapped for a fresh one.
- Requests older than `toleranceSeconds`, or more than `toleranceSeconds`
  in the future, are rejected before any HMAC work.
- Pass `now` to inject a clock in tests.

::: warning A window is not a guarantee
Inside the tolerance window, a captured request can still be replayed.
If duplicates matter, also record processed event IDs.
:::

::: info Header names and formats
Header names and exact signing formats vary between senders. Check that the
sender's scheme matches `${timestamp}.${body}` before relying on this.
:::
