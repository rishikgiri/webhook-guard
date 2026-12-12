import { describe, expect, it } from "vitest";
import { verifyHmacSha256 } from "../../src/crypto/hmac.js";
import { signHex } from "../helpers.js";

const rawBody = '{"event":"user.created"}';
const oldSecret = "old-secret";
const newSecret = "new-secret";

describe("secret rotation", () => {
  it("accepts a signature from the first secret", () => {
    expect(
      verifyHmacSha256({
        rawBody,
        signature: signHex(newSecret, rawBody),
        secret: [newSecret, oldSecret]
      })
    ).toEqual({ valid: true, secretIndex: 0 });
  });

  it("accepts a signature from a later secret and reports its index", () => {
    expect(
      verifyHmacSha256({
        rawBody,
        signature: signHex(oldSecret, rawBody),
        secret: [newSecret, oldSecret]
      })
    ).toEqual({ valid: true, secretIndex: 1 });
  });

  it("reports the first match if the same secret appears twice", () => {
    expect(
      verifyHmacSha256({
        rawBody,
        signature: signHex(oldSecret, rawBody),
        secret: [oldSecret, oldSecret]
      })
    ).toEqual({ valid: true, secretIndex: 0 });
  });

  it("rejects a signature from none of the secrets", () => {
    expect(
      verifyHmacSha256({
        rawBody,
        signature: signHex("unknown", rawBody),
        secret: [newSecret, oldSecret]
      })
    ).toEqual({ valid: false, reason: "SIGNATURE_MISMATCH" });
  });

  it.each([
    ["an empty list", []],
    ["a list containing an empty secret", [newSecret, ""]],
    ["a list containing a non-string", [newSecret, 1]]
  ])("rejects %s as MISSING_SECRET", (_label, secret) => {
    const loose = verifyHmacSha256 as (o: unknown) => unknown;
    expect(loose({ rawBody, signature: signHex(newSecret, rawBody), secret })).toEqual({
      valid: false,
      reason: "MISSING_SECRET"
    });
  });

  it("does not mutate the provided secret list", () => {
    const secrets = Object.freeze([newSecret, oldSecret]);
    verifyHmacSha256({
      rawBody,
      signature: signHex(oldSecret, rawBody),
      secret: secrets
    });
    expect(secrets).toEqual([newSecret, oldSecret]);
  });
});
