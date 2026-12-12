import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return { ...actual, timingSafeEqual: vi.fn(actual.timingSafeEqual) };
});

const crypto = await import("node:crypto");
const { verifyHmacSha256 } = await import("../../src/crypto/hmac.js");

const secret = "test-secret";
const rawBody = "payload";
const signature = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
const spy = vi.mocked(crypto.timingSafeEqual);

afterEach(() => spy.mockClear());

describe("constant-time comparison", () => {
  it("uses timingSafeEqual for a matching signature", () => {
    expect(verifyHmacSha256({ rawBody, signature, secret }).valid).toBe(true);
    expect(spy).toHaveBeenCalledTimes(1);
    const [a, b] = spy.mock.calls[0]!;
    expect((a as Buffer).length).toBe(32);
    expect((b as Buffer).length).toBe(32);
  });

  it("uses timingSafeEqual for a mismatching signature", () => {
    verifyHmacSha256({ rawBody, signature: "f".repeat(64), secret });
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("does not reach the comparison for malformed input", () => {
    verifyHmacSha256({ rawBody, signature: "abc", secret });
    expect(spy).not.toHaveBeenCalled();
  });
});
