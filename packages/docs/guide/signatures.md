# Signature Verification

`verifyHmacSha256` computes `HMAC-SHA256(secret, rawBody)` and compares it
with the received hex signature using `crypto.timingSafeEqual`.

## What it checks

- The signature is exactly 64 hexadecimal characters (case-insensitive).
- The HMAC of the raw body under your secret matches, compared in constant time.
- An empty secret or signature is always rejected.
- The body must be a `string` (encoded as UTF-8), `Buffer` or `Uint8Array`.

It never throws for bad input; it returns `{ valid: false, reason }`. Use
`assertHmacSha256` if you prefer a thrown `WebhookVerificationError`.

Log `reason` server-side, but respond to the sender with a plain `401`.

## What it does not do yet

::: danger Not a universal webhook verifier
Providers sign differently. Many prefix the signature (`sha256=...`), use
base64, or sign `timestamp + "." + body`. This function accepts only a bare
hex digest of the body. Provider adapters are planned for a later release.
:::

- **Replay protection:** without a signed timestamp, a captured valid request
  can be replayed. Timestamp-aware verification is the next milestone.
- **Duplicate delivery:** providers retry. Track event IDs until idempotency
  support lands.

## Best practices

1. Read the raw body before any JSON parsing.
2. Keep the secret in an environment variable or a secret manager.
3. Return `401` on failure and do no work before verifying.
4. Rotate secrets periodically.
