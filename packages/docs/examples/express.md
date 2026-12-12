# Express

Use `express.raw()` on the webhook route so the handler receives the
exact bytes that were signed.

```ts
import express from "express";
import { verifyHmacSha256 } from "@rkgiri/webhook-guard";

const app = express();
const secret = process.env.WEBHOOK_SECRET!;

app.post(
  "/webhooks",
  express.raw({ type: "application/json", limit: "1mb" }),
  (req, res) => {
    const signature = req.get("x-signature") ?? "";

    if (!verifyHmacSha256({ rawBody: req.body, signature, secret }).valid) {
      res.status(401).json({ error: "Invalid signature" });
      return;
    }

    const event = JSON.parse(req.body.toString("utf8"));
    // handle event...
    res.status(200).json({ received: true });
  }
);

app.listen(3000);
```

::: tip
Do not register `express.json()` globally before this route, or the raw
body will already be consumed.
:::

The full, tested example lives in
`packages/webhook-guard/examples/express` in the repository.
