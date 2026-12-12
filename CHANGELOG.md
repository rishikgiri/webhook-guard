# Changelog

## 0.1.0 (2026-12-12)

First release, published to npm as `@rkgiri/webhook-guard`.

- `verifyHmacSha256` / `assertHmacSha256`: HMAC-SHA256 over the raw body,
  constant-time comparison, typed failure reasons.
- `verifyTimestampedHmac` / `assertTimestampedHmac`: HMAC-SHA256 over
  `${timestamp}.${body}` with a tolerance window (default 300 s).
- Secret rotation (`secret: string[]`, reports `secretIndex`).
- Hex (default) or base64 signatures; optional required prefix.
- `WebhookError`, `WebhookVerificationError`, `isWebhookVerificationError`.
- ESM and CommonJS builds with TypeScript declarations. No runtime dependencies.
