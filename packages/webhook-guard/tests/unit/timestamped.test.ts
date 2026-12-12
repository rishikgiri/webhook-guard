import { describe, expect, it } from "vitest";
import {
  DEFAULT_TOLERANCE_SECONDS,
  assertTimestampedHmac,
  verifyTimestampedHmac
} from "../../src/crypto/timestamped.js";
import { WebhookVerificationError } from "../../src/errors/webhook-error.js";
import { signHex } from "../helpers.js";

const secret = "ts-secret";
const rawBody = '{"id":"evt_1","type":"invoice.paid"}';
const NOW_SECONDS = 1_800_000_000;
const now = () => NOW_SECONDS * 1000;

function signAt(ts: string | number, body: string | Uint8Array = rawBody, key = secret) {
  return signHex(key, Buffer.concat([Buffer.from(`${ts}.`), Buffer.from(body)]));
}

const base = (overrides: Partial<Parameters<typeof verifyTimestampedHmac>[0]> = {}) => ({
  rawBody,
  secret,
  timestamp: String(NOW_SECONDS),
  signature: signAt(NOW_SECONDS),
  now,
  ...overrides
});

describe("verifyTimestampedHmac: valid requests", () => {
  it("accepts a fresh, correctly signed request", () => {
    expect(verifyTimestampedHmac(base())).toEqual({ valid: true, secretIndex: 0 });
  });

  it("accepts a numeric timestamp", () => {
    expect(verifyTimestampedHmac(base({ timestamp: NOW_SECONDS })).valid).toBe(true);
  });

  it("accepts Buffer and Uint8Array bodies", () => {
    expect(verifyTimestampedHmac(base({ rawBody: Buffer.from(rawBody) })).valid).toBe(
      true
    );
    expect(
      verifyTimestampedHmac(base({ rawBody: new TextEncoder().encode(rawBody) })).valid
    ).toBe(true);
  });

  it("defaults to a 5 minute tolerance", () => {
    expect(DEFAULT_TOLERANCE_SECONDS).toBe(300);
  });

  it("uses Date.now when no clock is injected", () => {
    const ts = Math.floor(Date.now() / 1000);
    const { now: _ignored, ...options } = base({ timestamp: ts, signature: signAt(ts) });
    void _ignored;
    expect(verifyTimestampedHmac(options).valid).toBe(true);
  });
});

describe("verifyTimestampedHmac: tolerance window", () => {
  it.each([
    [-300, true],
    [-301, false],
    [300, true],
    [301, false]
  ])("offset %i s from now -> valid=%s", (offset, valid) => {
    const ts = NOW_SECONDS + offset;
    expect(
      verifyTimestampedHmac(base({ timestamp: ts, signature: signAt(ts) })).valid
    ).toBe(valid);
  });

  it("reports TIMESTAMP_TOO_OLD for old requests", () => {
    const ts = NOW_SECONDS - 3600;
    expect(verifyTimestampedHmac(base({ timestamp: ts, signature: signAt(ts) }))).toEqual(
      {
        valid: false,
        reason: "TIMESTAMP_TOO_OLD"
      }
    );
  });

  it("reports TIMESTAMP_IN_FUTURE for future requests", () => {
    const ts = NOW_SECONDS + 3600;
    expect(verifyTimestampedHmac(base({ timestamp: ts, signature: signAt(ts) }))).toEqual(
      {
        valid: false,
        reason: "TIMESTAMP_IN_FUTURE"
      }
    );
  });

  it("honours a custom tolerance", () => {
    const ts = NOW_SECONDS - 60;
    const options = base({ timestamp: ts, signature: signAt(ts) });
    expect(verifyTimestampedHmac({ ...options, toleranceSeconds: 30 }).valid).toBe(false);
    expect(verifyTimestampedHmac({ ...options, toleranceSeconds: 60 }).valid).toBe(true);
  });

  it("a tolerance of 0 accepts only the current second", () => {
    expect(verifyTimestampedHmac({ ...base(), toleranceSeconds: 0 }).valid).toBe(true);
    const ts = NOW_SECONDS - 1;
    expect(
      verifyTimestampedHmac({
        ...base({ timestamp: ts, signature: signAt(ts) }),
        toleranceSeconds: 0
      }).valid
    ).toBe(false);
  });

  it("rejects millisecond timestamps as malformed", () => {
    const ms = NOW_SECONDS * 1000;
    expect(verifyTimestampedHmac(base({ timestamp: ms, signature: signAt(ms) }))).toEqual(
      {
        valid: false,
        reason: "MALFORMED_TIMESTAMP"
      }
    );
  });
});

describe("verifyTimestampedHmac: timestamp binding", () => {
  it("rejects a valid signature replayed with a fresh timestamp", () => {
    const oldTs = NOW_SECONDS - 3600;
    const oldSignature = signAt(oldTs);
    expect(
      verifyTimestampedHmac(base({ timestamp: NOW_SECONDS, signature: oldSignature }))
    ).toEqual({ valid: false, reason: "SIGNATURE_MISMATCH" });
  });

  it("rejects a body-only signature (timestamp not signed)", () => {
    expect(verifyTimestampedHmac(base({ signature: signHex(secret, rawBody) }))).toEqual({
      valid: false,
      reason: "SIGNATURE_MISMATCH"
    });
  });

  it("rejects a changed payload", () => {
    expect(verifyTimestampedHmac(base({ rawBody: '{"id":"evt_2"}' })).valid).toBe(false);
  });

  it("signs the timestamp exactly as received (leading zeros matter)", () => {
    const padded = `0${NOW_SECONDS}`;
    expect(
      verifyTimestampedHmac(base({ timestamp: padded, signature: signAt(padded) })).valid
    ).toBe(true);
    expect(verifyTimestampedHmac(base({ timestamp: padded })).valid).toBe(false);
  });
});

describe("verifyTimestampedHmac: malformed input", () => {
  it.each([
    ["empty string", ""],
    ["undefined", undefined],
    ["null", null]
  ])("rejects a %s timestamp as MISSING_TIMESTAMP", (_label, timestamp) => {
    const loose = verifyTimestampedHmac as (o: unknown) => unknown;
    expect(loose({ ...base(), timestamp })).toEqual({
      valid: false,
      reason: "MISSING_TIMESTAMP"
    });
  });

  it.each([
    ["decimal string", "1800000000.5"],
    ["negative string", "-1800000000"],
    ["ISO date", "2027-01-15T08:00:00Z"],
    ["whitespace", ` ${NOW_SECONDS}`],
    ["too many digits", "1".repeat(13)],
    ["fractional number", NOW_SECONDS + 0.5],
    ["negative number", -1],
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["unsafe integer", Number.MAX_SAFE_INTEGER + 2]
  ])("rejects a %s as MALFORMED_TIMESTAMP", (_label, timestamp) => {
    expect(verifyTimestampedHmac(base({ timestamp }))).toEqual({
      valid: false,
      reason: "MALFORMED_TIMESTAMP"
    });
  });

  it("checks secret, then signature, then timestamp, then body", () => {
    const loose = verifyTimestampedHmac as (o: unknown) => { reason?: string };
    expect(loose({ ...base(), secret: "", signature: "", timestamp: "" }).reason).toBe(
      "MISSING_SECRET"
    );
    expect(loose({ ...base(), signature: "bad", timestamp: "" }).reason).toBe(
      "MALFORMED_SIGNATURE"
    );
    expect(loose({ ...base(), timestamp: "", rawBody: 1 }).reason).toBe(
      "MISSING_TIMESTAMP"
    );
    expect(loose({ ...base(), rawBody: 1 }).reason).toBe("INVALID_BODY");
  });
});

describe("verifyTimestampedHmac: configuration errors", () => {
  it.each([-1, Number.NaN, Number.POSITIVE_INFINITY, "300"])(
    "throws RangeError for toleranceSeconds=%s",
    (toleranceSeconds) => {
      const loose = verifyTimestampedHmac as (o: unknown) => unknown;
      expect(() => loose({ ...base(), toleranceSeconds })).toThrow(RangeError);
    }
  );

  it("throws TypeError for a non-function clock", () => {
    const loose = verifyTimestampedHmac as (o: unknown) => unknown;
    expect(() => loose({ ...base(), now: 123 })).toThrow(TypeError);
  });
});

describe("assertTimestampedHmac", () => {
  it("returns the secret index on success", () => {
    expect(assertTimestampedHmac(base())).toEqual({ secretIndex: 0 });
  });

  it("throws WebhookVerificationError with the reason", () => {
    const ts = NOW_SECONDS - 3600;
    try {
      assertTimestampedHmac(base({ timestamp: ts, signature: signAt(ts) }));
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(WebhookVerificationError);
      expect((error as WebhookVerificationError).reason).toBe("TIMESTAMP_TOO_OLD");
    }
  });
});
