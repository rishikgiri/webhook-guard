# API Reference

## Verifiers

### `verifyHmacSha256(options)`

Verifies `HMAC-SHA256(secret, rawBody)`. No replay protection.

```ts
function verifyHmacSha256(options: VerifyHmacOptions): VerifyResult;
```

### `verifyTimestampedHmac(options)`

Verifies `HMAC-SHA256(secret, `${timestamp}.${rawBody}`)` and checks the
timestamp is within `toleranceSeconds` of now.

```ts
function verifyTimestampedHmac(options: VerifyTimestampedHmacOptions): VerifyResult;
```

### `assertHmacSha256(options)` / `assertTimestampedHmac(options)`

Same checks; throw `WebhookVerificationError` on failure and return
`{ secretIndex }` on success.

Verifiers never throw for bad request input. They throw `TypeError` or
`RangeError` only for invalid configuration.

### `DEFAULT_TOLERANCE_SECONDS`

`300`.

## Options

### Shared (`SignatureOptions`)

| Property    | Type                          | Default | Description                                        |
| ----------- | ----------------------------- | ------- | -------------------------------------------------- |
| `rawBody`   | `string \| Uint8Array`        |         | Exact raw body. `Buffer` works; strings are UTF-8. |
| `signature` | `string`                      |         | The received signature value.                      |
| `secret`    | `string \| readonly string[]` |         | Secret, or several during rotation.                |
| `encoding`  | `"hex" \| "base64"`           | `"hex"` | Signature encoding.                                |
| `prefix`    | `string`                      | none    | Required literal prefix, e.g. `"sha256="`.         |

### Timestamped (`VerifyTimestampedHmacOptions`)

All shared options, plus:

| Property           | Type               | Default    | Description                  |
| ------------------ | ------------------ | ---------- | ---------------------------- |
| `timestamp`        | `string \| number` |            | Unix time in seconds.        |
| `toleranceSeconds` | `number`           | `300`      | Allowed age and future skew. |
| `now`              | `() => number`     | `Date.now` | Clock in milliseconds.       |

## Results

```ts
type VerifyResult =
  { valid: true; secretIndex: number } | { valid: false; reason: VerifyFailureReason };
```

| Reason                | When                                                     |
| --------------------- | -------------------------------------------------------- |
| `MISSING_SECRET`      | No secret, an empty list, or an empty/non-string secret. |
| `MISSING_SIGNATURE`   | Signature is empty or not a string.                      |
| `MALFORMED_SIGNATURE` | Wrong prefix, encoding or length.                        |
| `MISSING_TIMESTAMP`   | Timestamp is empty or missing.                           |
| `MALFORMED_TIMESTAMP` | Not 1–12 digits of Unix seconds.                         |
| `TIMESTAMP_TOO_OLD`   | Older than `toleranceSeconds`.                           |
| `TIMESTAMP_IN_FUTURE` | More than `toleranceSeconds` ahead.                      |
| `INVALID_BODY`        | Body is not a string, `Buffer` or `Uint8Array`.          |
| `SIGNATURE_MISMATCH`  | Well-formed, but no secret produces this signature.      |

Checks run in that order. Log `reason` server-side; respond with a plain `401`.

## Errors

### `WebhookError`

Base class. Properties: `name`, `message`, `code`.

### `WebhookVerificationError`

Extends `WebhookError`. Adds `reason` (equal to `code`). Messages are fixed
strings and never contain the secret, signature, timestamp or body.

### `isWebhookVerificationError(error)`

Type guard that also recognises errors from another copy of the package
(for example ESM and CommonJS loaded side by side).
