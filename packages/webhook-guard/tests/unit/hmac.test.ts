import { describe, expect, it } from "vitest";
import { assertHmacSha256, verifyHmacSha256 } from "../../src/crypto/hmac.js";
import { WebhookVerificationError } from "../../src/errors/webhook-error.js";
import { signHex } from "../helpers.js";

const secret = "test-secret";
const rawBody = '{"event":"payment.success"}';
const signature = signHex(secret, rawBody);

describe("verifyHmacSha256: valid signatures", () => {
  it("accepts a valid signature over a string body", () => {
    expect(verifyHmacSha256({ rawBody, signature, secret })).toEqual({
      valid: true,
      secretIndex: 0
    });
  });

  it("accepts a valid signature over a Buffer body", () => {
    const body = Buffer.from(rawBody, "utf8");
    expect(verifyHmacSha256({ rawBody: body, signature, secret }).valid).toBe(true);
  });

  it("accepts a valid signature over a plain Uint8Array body", () => {
    const body = new TextEncoder().encode(rawBody);
    expect(verifyHmacSha256({ rawBody: body, signature, secret }).valid).toBe(true);
  });

  it("treats string and Buffer bodies with the same UTF-8 bytes identically", () => {
    const unicode = '{"name":"café ☕","emoji":"🚀"}';
    const sig = signHex(secret, unicode);
    expect(verifyHmacSha256({ rawBody: unicode, signature: sig, secret }).valid).toBe(
      true
    );
    expect(
      verifyHmacSha256({
        rawBody: Buffer.from(unicode, "utf8"),
        signature: sig,
        secret
      }).valid
    ).toBe(true);
  });

  it("verifies binary (non-UTF-8) Buffer bodies byte-for-byte", () => {
    const binary = Buffer.from([0x00, 0xff, 0xfe, 0x80, 0x0a]);
    const sig = signHex(secret, binary);
    expect(verifyHmacSha256({ rawBody: binary, signature: sig, secret }).valid).toBe(
      true
    );
  });

  it("accepts an empty body when correctly signed", () => {
    const sig = signHex(secret, "");
    expect(verifyHmacSha256({ rawBody: "", signature: sig, secret }).valid).toBe(true);
  });

  it("accepts uppercase and mixed-case hex", () => {
    const mixed = signature
      .split("")
      .map((c, i) => (i % 2 ? c.toUpperCase() : c))
      .join("");
    expect(
      verifyHmacSha256({ rawBody, signature: signature.toUpperCase(), secret }).valid
    ).toBe(true);
    expect(verifyHmacSha256({ rawBody, signature: mixed, secret }).valid).toBe(true);
  });
});

describe("verifyHmacSha256: RFC 4231 known-answer vectors", () => {
  it("matches test case 2 (key 'Jefe')", () => {
    expect(
      verifyHmacSha256({
        rawBody: "what do ya want for nothing?",
        secret: "Jefe",
        signature: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
      }).valid
    ).toBe(true);
  });

  it("matches test case 1 (binary key and 'Hi There')", () => {
    // The API takes string secrets; 0x0b is a single-byte UTF-8 code point.
    expect(
      verifyHmacSha256({
        rawBody: "Hi There",
        secret: "\x0b".repeat(20),
        signature: "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
      }).valid
    ).toBe(true);
  });
});

describe("verifyHmacSha256: rejections", () => {
  it("rejects a missing (empty) secret", () => {
    expect(verifyHmacSha256({ rawBody, signature, secret: "" })).toEqual({
      valid: false,
      reason: "MISSING_SECRET"
    });
  });

  it("rejects a missing (empty) signature", () => {
    expect(verifyHmacSha256({ rawBody, signature: "", secret })).toEqual({
      valid: false,
      reason: "MISSING_SIGNATURE"
    });
  });

  it("rejects a non-hex signature as malformed", () => {
    expect(verifyHmacSha256({ rawBody, signature: "invalid", secret })).toEqual({
      valid: false,
      reason: "MALFORMED_SIGNATURE"
    });
  });

  it("rejects a well-formed but wrong signature as a mismatch", () => {
    expect(verifyHmacSha256({ rawBody, signature: "0".repeat(64), secret })).toEqual({
      valid: false,
      reason: "SIGNATURE_MISMATCH"
    });
  });

  it("rejects a changed payload", () => {
    expect(
      verifyHmacSha256({ rawBody: '{"event":"payment.failed"}', signature, secret })
    ).toEqual({ valid: false, reason: "SIGNATURE_MISMATCH" });
  });

  it("rejects a single changed byte in a Buffer body", () => {
    const body = Buffer.from(rawBody, "utf8");
    const index = body.length - 2;
    body.writeUInt8(body.readUInt8(index) ^ 0x01, index);
    expect(verifyHmacSha256({ rawBody: body, signature, secret }).valid).toBe(false);
  });

  it("rejects a signature made with a different secret", () => {
    const forged = signHex("other-secret", rawBody);
    expect(verifyHmacSha256({ rawBody, signature: forged, secret })).toEqual({
      valid: false,
      reason: "SIGNATURE_MISMATCH"
    });
  });

  it("rejects a signature with one flipped hex digit", () => {
    const last = signature.at(-1) === "0" ? "1" : "0";
    const flipped = signature.slice(0, -1) + last;
    expect(verifyHmacSha256({ rawBody, signature: flipped, secret }).valid).toBe(false);
  });
});

describe("assertHmacSha256", () => {
  it("returns the matching secret index for a valid signature", () => {
    expect(assertHmacSha256({ rawBody, signature, secret })).toEqual({ secretIndex: 0 });
  });

  it.each([
    ["MISSING_SECRET", { rawBody, signature, secret: "" }],
    ["MISSING_SIGNATURE", { rawBody, signature: "", secret }],
    ["MALFORMED_SIGNATURE", { rawBody, signature: "xyz", secret }],
    ["SIGNATURE_MISMATCH", { rawBody: "tampered", signature, secret }]
  ] as const)("throws WebhookVerificationError with reason %s", (reason, options) => {
    try {
      assertHmacSha256(options);
      expect.unreachable("assertHmacSha256 should have thrown");
    } catch (error) {
      expect(error).toBeInstanceOf(WebhookVerificationError);
      expect((error as WebhookVerificationError).reason).toBe(reason);
      expect((error as WebhookVerificationError).code).toBe(reason);
    }
  });
});
