# webhook-guard

Secure and reliable webhook infrastructure for Node.js.

> **Status:** early development (`0.1.0`). The current release provides a
> generic HMAC-SHA256 verifier. Timestamp-aware verification, provider
> adapters, idempotency and retries are on the roadmap.

## Install

```sh
npm install webhook-guard
```

Requires Node.js 22+. Zero runtime dependencies.

## Usage

```ts
import { verifyHmacSha256 } from "webhook-guard";

const result = verifyHmacSha256({
  rawBody, // the exact raw request bytes, not re-serialized JSON
  signature, // hex-encoded HMAC-SHA256
  secret: process.env.WEBHOOK_SECRET!
});

if (!result.valid) {
  // reject with 401
}
```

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
pnpm docs:dev
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
