import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { verifyHmacSha256 } from "../../src/crypto/hmac.js";
import { verifyTimestampedHmac } from "../../src/crypto/timestamped.js";
import type { VerifyResult } from "../../src/types/index.js";

const reasonOf = (result: VerifyResult) => (result.valid ? undefined : result.reason);

const secret = "format-secret";
const rawBody = '{"event":"order.created"}';
const digest = createHmac("sha256", secret).update(rawBody).digest();
const hex = digest.toString("hex");
const b64 = digest.toString("base64");

describe("base64 encoding", () => {
  it("accepts a base64 signature when encoding is base64", () => {
    expect(
      verifyHmacSha256({ rawBody, secret, signature: b64, encoding: "base64" }).valid
    ).toBe(true);
  });

  it("rejects base64 when encoding is the default hex", () => {
    expect(verifyHmacSha256({ rawBody, secret, signature: b64 })).toEqual({
      valid: false,
      reason: "MALFORMED_SIGNATURE"
    });
  });

  it("rejects hex when encoding is base64", () => {
    expect(
      reasonOf(verifyHmacSha256({ rawBody, secret, signature: hex, encoding: "base64" }))
    ).toBe("MALFORMED_SIGNATURE");
  });

  it.each([
    ["missing padding", b64.replace(/=$/, "")],
    ["extra padding", `${b64}=`],
    ["base64url alphabet", b64.replace(/\+/g, "-").replace(/\//g, "_") + "-"],
    ["embedded whitespace", `${b64.slice(0, 10)} ${b64.slice(11)}`],
    ["too short", b64.slice(4)]
  ])("rejects %s", (_label, signature) => {
    expect(
      reasonOf(verifyHmacSha256({ rawBody, secret, signature, encoding: "base64" }))
    ).toBe("MALFORMED_SIGNATURE");
  });

  it("rejects non-canonical base64 (non-zero trailing bits)", () => {
    // Flip a low bit of the last data char: decodes to the same bytes in
    // Node's lenient decoder, but is not the canonical encoding.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const last = b64.at(-2) as string;
    const tweaked = alphabet[alphabet.indexOf(last) | 1] as string;
    const nonCanonical = `${b64.slice(0, -2)}${tweaked}=`;
    expect(Buffer.from(nonCanonical, "base64").equals(digest)).toBe(true);
    expect(
      reasonOf(
        verifyHmacSha256({ rawBody, secret, signature: nonCanonical, encoding: "base64" })
      )
    ).toBe("MALFORMED_SIGNATURE");
  });
});

describe("prefix", () => {
  it("accepts a signature with the configured prefix", () => {
    expect(
      verifyHmacSha256({ rawBody, secret, signature: `sha256=${hex}`, prefix: "sha256=" })
        .valid
    ).toBe(true);
  });

  it("requires the prefix when configured", () => {
    expect(
      verifyHmacSha256({ rawBody, secret, signature: hex, prefix: "sha256=" })
    ).toEqual({ valid: false, reason: "MALFORMED_SIGNATURE" });
  });

  it("matches the prefix case-sensitively", () => {
    expect(
      verifyHmacSha256({ rawBody, secret, signature: `SHA256=${hex}`, prefix: "sha256=" })
        .valid
    ).toBe(false);
  });

  it("rejects a prefixed signature when no prefix is configured", () => {
    expect(
      reasonOf(verifyHmacSha256({ rawBody, secret, signature: `sha256=${hex}` }))
    ).toBe("MALFORMED_SIGNATURE");
  });

  it("combines prefix and base64", () => {
    expect(
      verifyHmacSha256({
        rawBody,
        secret,
        signature: `v1=${b64}`,
        prefix: "v1=",
        encoding: "base64"
      }).valid
    ).toBe(true);
  });

  it("works with timestamped verification", () => {
    const ts = "1800000000";
    const sig = createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex");
    expect(
      verifyTimestampedHmac({
        rawBody,
        secret,
        timestamp: ts,
        signature: `v1=${sig}`,
        prefix: "v1=",
        now: () => 1_800_000_000_000
      }).valid
    ).toBe(true);
  });
});

describe("configuration errors", () => {
  const loose = verifyHmacSha256 as (o: unknown) => unknown;

  it.each(["utf8", "base64url", "HEX", 1])(
    "throws TypeError for encoding=%s",
    (encoding) => {
      expect(() => loose({ rawBody, secret, signature: hex, encoding })).toThrow(
        TypeError
      );
    }
  );

  it.each(["", 1, null])("throws TypeError for prefix=%s", (prefix) => {
    expect(() => loose({ rawBody, secret, signature: hex, prefix })).toThrow(TypeError);
  });

  it("configuration error messages do not include the secret", () => {
    try {
      loose({ rawBody, secret, signature: hex, encoding: "nope" });
    } catch (error) {
      expect(String(error)).not.toContain(secret);
    }
  });
});
