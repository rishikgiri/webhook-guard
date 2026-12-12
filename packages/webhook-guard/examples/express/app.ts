import express, { type Express } from "express";
import { verifyHmacSha256 } from "../../src/index.js";

export function createApp(secret: string): Express {
  const app = express();

  // Keep the raw bytes: the signature covers them, not parsed JSON.
  app.post(
    "/webhooks",
    express.raw({ type: "application/json", limit: "1mb" }),
    (req, res) => {
      const rawBody: unknown = req.body;
      const signature = req.get("x-signature") ?? "";

      if (!Buffer.isBuffer(rawBody)) {
        res.status(400).json({ error: "Expected a raw JSON body" });
        return;
      }

      if (!verifyHmacSha256({ rawBody, signature, secret }).valid) {
        res.status(401).json({ error: "Invalid signature" });
        return;
      }

      let event: unknown;
      try {
        event = JSON.parse(rawBody.toString("utf8"));
      } catch {
        res.status(400).json({ error: "Malformed JSON" });
        return;
      }
      console.log("Verified webhook:", event);
      res.status(200).json({ received: true });
    }
  );

  return app;
}
