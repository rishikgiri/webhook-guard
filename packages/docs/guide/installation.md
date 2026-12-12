# Installation

Webhook Guard requires **Node.js 22 or newer**.

::: code-group

```sh [pnpm]
pnpm add webhook-guard
```

```sh [npm]
npm install webhook-guard
```

```sh [yarn]
yarn add webhook-guard
```

:::

The package ships ESM and CommonJS builds with TypeScript types:

```ts
import { verifyHmacSha256 } from "webhook-guard"; // ESM
const { verifyHmacSha256 } = require("webhook-guard"); // CommonJS
```

It has no runtime dependencies.
