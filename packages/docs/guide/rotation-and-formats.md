# Secret Rotation & Formats

Both `verifyHmacSha256` and `verifyTimestampedHmac` support these options.

## Rotating secrets

Pass a list of secrets. A signature from any of them is accepted, and the
result tells you which one matched:

```ts
const result = verifyHmacSha256({
  rawBody,
  signature,
  secret: [process.env.WEBHOOK_SECRET_NEW!, process.env.WEBHOOK_SECRET_OLD!]
});

if (result.valid && result.secretIndex === 1) {
  // Sender still uses the old secret.
}
```

Every secret is checked on every request, so timing doesn't reveal which
one matched. An empty list, or any empty secret, gives `MISSING_SECRET`.

Typical rotation: add the new secret first, switch the sender, wait for
`secretIndex === 1` to stop appearing, then remove the old secret.

## Signature encoding

```ts
verifyHmacSha256({ rawBody, signature, secret, encoding: "base64" });
```

- `"hex"` (default): exactly 64 hex characters, any case.
- `"base64"`: exactly 44 characters of standard, padded, canonical base64.
  base64url is not accepted.

## Required prefix

Some senders prefix the value, such as `sha256=...` or `v1=...`:

```ts
verifyHmacSha256({ rawBody, signature, secret, prefix: "sha256=" });
```

When `prefix` is set, it must be present (case-sensitive). When it's not
set, prefixed values are rejected as `MALFORMED_SIGNATURE`.

## Configuration errors

An invalid `encoding`, `prefix`, `toleranceSeconds` or `now` is a programmer
error, so it **throws** (`TypeError` / `RangeError`) instead of failing
every request silently. Bad request input never throws.
