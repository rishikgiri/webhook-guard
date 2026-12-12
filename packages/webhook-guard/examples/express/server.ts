import { createApp } from "./app.js";

const secret = process.env.WEBHOOK_SECRET;
if (!secret) {
  throw new Error("Set WEBHOOK_SECRET before starting the example server.");
}

const port = Number(process.env.PORT ?? 3000);
createApp(secret).listen(port, () => {
  console.log(`Listening on http://localhost:${port}/webhooks`);
});
