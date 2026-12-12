# Installation

Webhook Guard requires **Node.js 22 or newer**.

::: code-group

```sh [pnpm]
pnpm add @rkgiri/webhook-guard
```

```sh [npm]
npm install @rkgiri/webhook-guard
```

```sh [yarn]
yarn add @rkgiri/webhook-guard
```

:::

The package ships ESM and CommonJS builds with TypeScript types:

```ts
import { verifyHmacSha256 } from "@rkgiri/webhook-guard"; // ESM
const { verifyHmacSha256 } = require("@rkgiri/webhook-guard"); // CommonJS
```

It has no runtime dependencies.
