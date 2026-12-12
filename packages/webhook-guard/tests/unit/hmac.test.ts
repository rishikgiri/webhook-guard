import { describe, expect, it } from "vitest";
import { createHmac } from "node:crypto";
import { verifyHmacSha256 } from "../../src/crypto/hmac.js";

describe("verifyHmacSha256", () => {
  const secret = "test-secret";
  const rawBody = '{"event":"payment.success"}';
  const signature = createHmac("sha256", secret).update(rawBody).digest("hex");

  it("accepts a valid signature", () => {
    expect(verifyHmacSha256({ rawBody, signature, secret }).valid).toBe(true);
  });

  it("accepts a valid signature over a Buffer body", () => {
    const result = verifyHmacSha256({
      rawBody: Buffer.from(rawBody, "utf8"),
      signature,
      secret
    });
    expect(result.valid).toBe(true);
  });

  it("accepts an uppercase hex signature", () => {
    const result = verifyHmacSha256({
      rawBody,
      signature: signature.toUpperCase(),
      secret
    });
    expect(result.valid).toBe(true);
  });

  it("rejects an invalid signature", () => {
    expect(verifyHmacSha256({ rawBody, signature: "invalid", secret }).valid).toBe(false);
  });

  it("rejects a missing secret", () => {
    expect(verifyHmacSha256({ rawBody, signature, secret: "" }).valid).toBe(false);
  });

  it("rejects a missing signature", () => {
    expect(verifyHmacSha256({ rawBody, signature: "", secret }).valid).toBe(false);
  });

  it("rejects a changed payload", () => {
    const result = verifyHmacSha256({
      rawBody: '{"event":"payment.failed"}',
      signature,
      secret
    });
    expect(result.valid).toBe(false);
  });

  it("rejects a signature made with a different secret", () => {
    const forged = createHmac("sha256", "other-secret").update(rawBody).digest("hex");
    expect(verifyHmacSha256({ rawBody, signature: forged, secret }).valid).toBe(false);
  });
});
