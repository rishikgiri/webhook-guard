# Signature Verification

`verifyHmacSha256` computes `HMAC-SHA256(secret, rawBody)` and compares it
with the received hex signature using `crypto.timingSafeEqual`.

## What it checks

- The signature is a well-formed SHA-256 digest (64 hex characters by default).
- The HMAC of the raw body under your secret matches, compared in constant time.
- An empty secret or signature is always rejected.
- The body must be a `string` (encoded as UTF-8), `Buffer` or `Uint8Array`.

It never throws for bad input; it returns `{ valid: false, reason }`. Use
`assertHmacSha256` if you prefer a thrown `WebhookVerificationError`.

Log `reason` server-side, but respond to the sender with a plain `401`.

## Options

- Base64 signatures, a required prefix such as `sha256=`, and multiple
  secrets are supported: see [Rotation & Formats](/guide/rotation-and-formats).
- If the sender signs a timestamp, use `verifyTimestampedHmac` instead: see
  [Replay Protection](/guide/replay-protection).

## Limits

::: danger Not a provider-specific verifier
Senders sign in different ways. webhook-guard verifies two generic schemes:
`HMAC(body)` and `HMAC(timestamp + "." + body)`. Confirm your sender's
scheme matches before relying on it. Provider adapters are planned.
:::

- **Replays:** `verifyHmacSha256` has no replay protection.
- **Duplicate delivery:** senders retry. Track event IDs until idempotency
  support lands.

## Best practices

1. Read the raw body before any JSON parsing.
2. Keep the secret in an environment variable or a secret manager.
3. Return `401` on failure and do no work before verifying.
4. Rotate secrets periodically.
