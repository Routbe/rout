import { describe, expect, it } from "vitest";
import { canonicalJson, idempotencyRequestInput, parseIdempotencyKey } from "./idempotency";

describe("idempotency keys", () => {
  it("accepts UUIDs and host-minted tokens, refuses short or spaced values", () => {
    expect(parseIdempotencyKey("123e4567-e89b-12d3-a456-426614174000")).not.toBeNull();
    expect(parseIdempotencyKey("  agent-op-00000001  ")).toBe("agent-op-00000001");
    expect(parseIdempotencyKey("short")).toBeNull();
    expect(parseIdempotencyKey("has spaces in it ok")).toBeNull();
    expect(parseIdempotencyKey(null)).toBeNull();
  });
  it("canonicalises bodies so key order and undefined never change the fingerprint", () => {
    expect(canonicalJson({ b: 1, a: { d: undefined, c: [2, { y: 1, x: 2 }] } })).toBe(
      canonicalJson({ a: { c: [2, { x: 2, y: 1 }] }, b: 1 }),
    );
    expect(idempotencyRequestInput("create", { name: "A" })).not.toBe(idempotencyRequestInput("create", { name: "B" }));
    expect(idempotencyRequestInput("create", { name: "A" })).not.toBe(idempotencyRequestInput("other", { name: "A" }));
  });
});
