import { describe, expect, it } from "vitest";
import { createHmac } from "node:crypto";
import { verifyHmacSha256 } from "../../src/crypto/hmac.js";

describe("verifyHmacSha256 security", () => {
  const secret = "test-secret";
  const rawBody = '{"event":"payment.success","amount":100}';
  const signature = createHmac("sha256", secret).update(rawBody).digest("hex");

  it("rejects re-serialized JSON whose bytes differ from the original", () => {
    const reserialized = JSON.stringify(JSON.parse(rawBody), null, 2);
    expect(verifyHmacSha256({ rawBody: reserialized, signature, secret }).valid).toBe(
      false
    );
  });

  it("rejects a truncated signature", () => {
    expect(
      verifyHmacSha256({ rawBody, signature: signature.slice(0, 62), secret }).valid
    ).toBe(false);
  });

  it("rejects an over-long signature", () => {
    expect(verifyHmacSha256({ rawBody, signature: `${signature}00`, secret }).valid).toBe(
      false
    );
  });

  it("rejects a provider-prefixed signature (needs an adapter)", () => {
    expect(
      verifyHmacSha256({ rawBody, signature: `sha256=${signature}`, secret }).valid
    ).toBe(false);
  });

  it("rejects non-hex characters of the right length", () => {
    expect(verifyHmacSha256({ rawBody, signature: "z".repeat(64), secret }).valid).toBe(
      false
    );
  });

  it("rejects a signature with surrounding whitespace", () => {
    expect(verifyHmacSha256({ rawBody, signature: ` ${signature}`, secret }).valid).toBe(
      false
    );
  });

  it("does not throw on non-string input from untyped callers", () => {
    const loose = verifyHmacSha256 as (o: unknown) => { valid: boolean };
    expect(loose({ rawBody, signature: undefined, secret }).valid).toBe(false);
    expect(loose({ rawBody, signature, secret: undefined }).valid).toBe(false);
    expect(loose({ rawBody: { a: 1 }, signature, secret }).valid).toBe(false);
  });
});
