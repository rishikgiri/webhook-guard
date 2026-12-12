import { describe, expect, it } from "vitest";
import { assertHmacSha256, verifyHmacSha256 } from "../../src/crypto/hmac.js";
import { signHex } from "../helpers.js";

const secret = "super-secret-value-do-not-leak";
const rawBody = '{"event":"payment.success","amount":100}';
const signature = signHex(secret, rawBody);

type Loose = (options: unknown) => ReturnType<typeof verifyHmacSha256>;
const verifyLoose = verifyHmacSha256 as Loose;

describe("raw body handling", () => {
  it("rejects re-serialized JSON whose bytes differ from the original", () => {
    const pretty = JSON.stringify(JSON.parse(rawBody), null, 2);
    expect(verifyHmacSha256({ rawBody: pretty, signature, secret }).valid).toBe(false);
  });

  it("rejects JSON with reordered keys", () => {
    const reordered = '{"amount":100,"event":"payment.success"}';
    expect(verifyHmacSha256({ rawBody: reordered, signature, secret }).valid).toBe(false);
  });

  it("rejects a body with a trailing newline added", () => {
    expect(verifyHmacSha256({ rawBody: `${rawBody}\n`, signature, secret }).valid).toBe(
      false
    );
  });
});

describe("malformed signatures", () => {
  it.each([
    ["truncated (62 chars)", signature.slice(0, 62)],
    ["odd length (63 chars)", signature.slice(0, 63)],
    ["over-long (66 chars)", `${signature}00`],
    ["double length (128 chars)", signature + signature],
    ["sha256= prefix", `sha256=${signature}`],
    ["0x prefix", `0x${signature.slice(2)}`],
    ["non-hex letters", "z".repeat(64)],
    ["leading whitespace", ` ${signature.slice(1)}`],
    ["trailing whitespace", `${signature} `],
    ["trailing newline", `${signature}\n`],
    ["base64 of the digest", Buffer.from(signature, "hex").toString("base64")],
    ["unicode digits", "٠".repeat(64)]
  ])("rejects %s as MALFORMED_SIGNATURE", (_label, value) => {
    expect(verifyHmacSha256({ rawBody, signature: value, secret })).toEqual({
      valid: false,
      reason: "MALFORMED_SIGNATURE"
    });
  });
});

describe("untyped (JavaScript) callers", () => {
  it.each([
    [
      "undefined signature",
      { rawBody, signature: undefined, secret },
      "MISSING_SIGNATURE"
    ],
    ["numeric signature", { rawBody, signature: 123, secret }, "MISSING_SIGNATURE"],
    ["undefined secret", { rawBody, signature, secret: undefined }, "MISSING_SECRET"],
    [
      "Buffer secret",
      { rawBody, signature, secret: Buffer.from(secret) },
      "MISSING_SECRET"
    ],
    ["object body", { rawBody: { event: "x" }, signature, secret }, "INVALID_BODY"],
    ["undefined body", { rawBody: undefined, signature, secret }, "INVALID_BODY"],
    ["null body", { rawBody: null, signature, secret }, "INVALID_BODY"],
    ["number body", { rawBody: 42, signature, secret }, "INVALID_BODY"]
  ])("returns a failure instead of throwing for %s", (_label, options, reason) => {
    expect(verifyLoose(options)).toEqual({ valid: false, reason });
  });
});

describe("no secret leakage", () => {
  const failing = [
    { rawBody, signature: "0".repeat(64), secret },
    { rawBody, signature: "not-hex", secret },
    { rawBody: "tampered", signature, secret }
  ];

  it.each(failing)("error message, stack and JSON never contain inputs", (options) => {
    let caught: unknown;
    try {
      assertHmacSha256(options);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(Error);
    const error = caught as Error;
    const surfaces = [
      error.message,
      String(error.stack),
      String(error),
      JSON.stringify(error),
      JSON.stringify(Object.getOwnPropertyDescriptors(error))
    ].join("\n");

    expect(surfaces).not.toContain(secret);
    expect(surfaces).not.toContain(options.signature);
    expect(surfaces).not.toContain(signature);
    expect(surfaces).not.toContain(options.rawBody);
  });

  it("failure results contain only valid and reason", () => {
    const result = verifyHmacSha256({ rawBody, signature: "0".repeat(64), secret });
    expect(Object.keys(result).sort()).toEqual(["reason", "valid"]);
  });
});
