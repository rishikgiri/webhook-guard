# API Reference

## `verifyHmacSha256(options)`

Verifies a hex-encoded HMAC-SHA256 signature over the raw request body.

```ts
function verifyHmacSha256(options: VerifyHmacOptions): VerifyResult;
```

### `VerifyHmacOptions`

| Property    | Type                             | Description                         |
| ----------- | -------------------------------- | ----------------------------------- |
| `rawBody`   | `string \| Buffer \| Uint8Array` | The exact raw request body.         |
| `signature` | `string`                         | Hex-encoded HMAC-SHA256 (64 chars). |
| `secret`    | `string`                         | The shared signing secret.          |

### `VerifyResult`

| Property | Type      | Description                           |
| -------- | --------- | ------------------------------------- |
| `valid`  | `boolean` | `true` only if the signature matches. |

## `WebhookError`

A base `Error` subclass (`name === "WebhookError"`) reserved for future
APIs that throw on verification failure.
