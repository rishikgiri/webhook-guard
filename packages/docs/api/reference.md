# API Reference

## `verifyHmacSha256(options)`

Verifies a hex-encoded HMAC-SHA256 signature over the raw request body.
Never throws for bad input.

```ts
function verifyHmacSha256(options: VerifyHmacOptions): VerifyResult;
```

## `assertHmacSha256(options)`

Runs the same checks and throws a `WebhookVerificationError` on failure.

```ts
function assertHmacSha256(options: VerifyHmacOptions): void;
```

## Types

### `VerifyHmacOptions`

| Property    | Type                   | Description                                            |
| ----------- | ---------------------- | ------------------------------------------------------ |
| `rawBody`   | `string \| Uint8Array` | The exact raw body. `Buffer` works; strings are UTF-8. |
| `signature` | `string`               | Hex-encoded HMAC-SHA256, exactly 64 characters.        |
| `secret`    | `string`               | The shared signing secret. Must be non-empty.          |

### `VerifyResult`

```ts
type VerifyResult = { valid: true } | { valid: false; reason: VerifyFailureReason };
```

### `VerifyFailureReason`

| Reason                | When                                                |
| --------------------- | --------------------------------------------------- |
| `MISSING_SECRET`      | Secret is empty or not a string.                    |
| `MISSING_SIGNATURE`   | Signature is empty or not a string.                 |
| `MALFORMED_SIGNATURE` | Signature is not exactly 64 hex characters.         |
| `INVALID_BODY`        | Body is not a string, `Buffer` or `Uint8Array`.     |
| `SIGNATURE_MISMATCH`  | Well-formed signature that does not match the body. |

## Errors

### `WebhookError`

Base class. Properties: `name`, `message`, `code` (a `WebhookErrorCode`).

### `WebhookVerificationError`

Extends `WebhookError`. Adds `reason` (equal to `code`). Messages are fixed
strings and never contain the secret, signature or body.

### `isWebhookVerificationError(error)`

Type guard. Unlike `instanceof`, it also recognises errors thrown by another
copy of the package (for example ESM and CommonJS loaded side by side).
