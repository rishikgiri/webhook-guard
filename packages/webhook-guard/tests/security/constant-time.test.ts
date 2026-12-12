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

  it("compares against every rotated secret, even after a match", () => {
    const result = verifyHmacSha256({
      rawBody,
      signature,
      secret: [secret, "second", "third"]
    });
    expect(result).toEqual({ valid: true, secretIndex: 0 });
    expect(spy).toHaveBeenCalledTimes(3);
  });

  it("uses timingSafeEqual for timestamped verification", async () => {
    const { verifyTimestampedHmac } = await import("../../src/crypto/timestamped.js");
    const ts = "1800000000";
    const sig = crypto
      .createHmac("sha256", secret)
      .update(`${ts}.${rawBody}`)
      .digest("hex");
    const result = verifyTimestampedHmac({
      rawBody,
      signature: sig,
      secret,
      timestamp: ts,
      now: () => 1_800_000_000_000
    });
    expect(result.valid).toBe(true);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("does not reach the comparison for malformed input", () => {
    verifyHmacSha256({ rawBody, signature: "abc", secret });
    expect(spy).not.toHaveBeenCalled();
  });
});
