import { describe, expect, it } from "vitest";
import {
  WebhookError,
  WebhookVerificationError,
  isWebhookVerificationError
} from "../../src/errors/webhook-error.js";
import type { VerifyFailureReason } from "../../src/types/index.js";

const REASONS: VerifyFailureReason[] = [
  "MISSING_SECRET",
  "MISSING_SIGNATURE",
  "MALFORMED_SIGNATURE",
  "INVALID_BODY",
  "SIGNATURE_MISMATCH"
];

describe("WebhookError", () => {
  it("is an Error with a name and code", () => {
    const error = new WebhookError("SIGNATURE_MISMATCH", "boom");
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe("WebhookError");
    expect(error.code).toBe("SIGNATURE_MISMATCH");
    expect(error.message).toBe("boom");
    expect(error.stack).toBeTypeOf("string");
  });
});

describe("WebhookVerificationError", () => {
  it.each(REASONS)("has a fixed, non-empty message for %s", (reason) => {
    const error = new WebhookVerificationError(reason);
    expect(error).toBeInstanceOf(WebhookError);
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe("WebhookVerificationError");
    expect(error.reason).toBe(reason);
    expect(error.code).toBe(reason);
    expect(error.message.length).toBeGreaterThan(0);
  });
});

describe("isWebhookVerificationError", () => {
  it("recognises real instances", () => {
    expect(
      isWebhookVerificationError(new WebhookVerificationError("MISSING_SECRET"))
    ).toBe(true);
  });

  it("recognises structurally equivalent errors from another module copy", () => {
    const foreign = Object.assign(new Error("x"), {
      name: "WebhookVerificationError",
      reason: "SIGNATURE_MISMATCH"
    });
    expect(isWebhookVerificationError(foreign)).toBe(true);
  });

  it.each([
    null,
    undefined,
    "WebhookVerificationError",
    new Error("plain"),
    new WebhookError("MISSING_SECRET", "base class only"),
    { name: "WebhookVerificationError", reason: "NOT_A_REASON" },
    { name: "WebhookVerificationError", reason: "toString" }
  ])("rejects %o", (value) => {
    expect(isWebhookVerificationError(value)).toBe(false);
  });
});
