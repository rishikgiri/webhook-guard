import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHmac } from "node:crypto";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createApp } from "../../examples/express/app.js";

const secret = "integration-secret";
let server: Server;
let baseUrl: string;

beforeAll(async () => {
  server = createApp(secret).listen(0);
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const { port } = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function sign(body: string): string {
  return createHmac("sha256", secret).update(body).digest("hex");
}

describe("Express integration", () => {
  const body = '{"event":"payment.success"}';

  it("accepts a correctly signed webhook", async () => {
    const res = await fetch(`${baseUrl}/webhooks`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-signature": sign(body) },
      body
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ received: true });
  });

  it("rejects a tampered body", async () => {
    const res = await fetch(`${baseUrl}/webhooks`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-signature": sign(body) },
      body: '{"event":"payment.failed"}'
    });
    expect(res.status).toBe(401);
  });

  it("rejects a missing signature header", async () => {
    const res = await fetch(`${baseUrl}/webhooks`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body
    });
    expect(res.status).toBe(401);
  });
});
