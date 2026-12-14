// @vitest-environment node
import { describe, expect, it } from "vitest";
import { decryptObject, encryptObject, sha256Hex, type TransitClient } from "./envelope";

/** Fake Transit: wraps by XOR+tag so tests prove wrap/unwrap is used. */
function fakeTransit(): TransitClient & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async wrapDek(dek) { calls.push("wrap"); return `vault:v1:${btoa(dek.split("").reverse().join(""))}`; },
    async unwrapDek(wrapped) {
      calls.push("unwrap");
      if (!wrapped.startsWith("vault:v1:")) throw new Error("bad ciphertext");
      return atob(wrapped.slice(9)).split("").reverse().join("");
    },
  };
}

describe("storage envelope encryption", () => {
  it("round-trips and never stores plaintext or a raw DEK", async () => {
    const transit = fakeTransit();
    const plain = new TextEncoder().encode("geheime foto-bytes");
    const { ciphertext, metadata } = await encryptObject(transit, "client", "users/u1/a.jpg", plain, "image/jpeg");
    expect(new TextDecoder().decode(ciphertext)).not.toContain("geheime");
    expect(metadata["rout-sha256"]).toBe(await sha256Hex(plain));
    expect(metadata["rout-wrapped-dek"]).not.toContain("vault:");
    const out = await decryptObject(transit, "client", "users/u1/a.jpg", ciphertext, metadata);
    expect(out.plaintext).toEqual(plain);
    expect(out.contentType).toBe("image/jpeg");
    expect(transit.calls).toEqual(["wrap", "unwrap"]);
  });
  it("fresh DEK+IV per object: same plaintext encrypts differently", async () => {
    const transit = fakeTransit();
    const plain = new TextEncoder().encode("zelfde");
    const a = await encryptObject(transit, "client", "k", plain, "text/plain");
    const b = await encryptObject(transit, "client", "k", plain, "text/plain");
    expect(a.ciphertext).not.toEqual(b.ciphertext);
    expect(a.metadata["rout-iv"]).not.toBe(b.metadata["rout-iv"]);
  });
  it("AAD binds kind+key: a moved object does not open", async () => {
    const transit = fakeTransit();
    const { ciphertext, metadata } = await encryptObject(
      transit, "client", "users/u1/a.jpg", new TextEncoder().encode("x"), "image/jpeg");
    await expect(decryptObject(transit, "client", "users/u2/a.jpg", ciphertext, metadata)).rejects.toThrow();
    await expect(decryptObject(transit, "internal", "users/u1/a.jpg", ciphertext, metadata)).rejects.toThrow();
  });
  it("tampered ciphertext and tampered checksum both refuse", async () => {
    const transit = fakeTransit();
    const { ciphertext, metadata } = await encryptObject(
      transit, "client", "k", new TextEncoder().encode("data"), "text/plain");
    const flipped = new Uint8Array(ciphertext); flipped[0] ^= 1;
    await expect(decryptObject(transit, "client", "k", flipped, metadata)).rejects.toThrow();
    await expect(decryptObject(transit, "client", "k", ciphertext,
      { ...metadata, "rout-sha256": "0".repeat(64) })).rejects.toThrow(/checksum/);
  });
  it("plaintext objects and incomplete metadata refuse", async () => {
    const transit = fakeTransit();
    await expect(decryptObject(transit, "client", "k", new Uint8Array([1]), {})).rejects.toThrow(/not envelope/);
    await expect(decryptObject(transit, "client", "k", new Uint8Array([1]),
      { "rout-envelope": "v1" })).rejects.toThrow(/incomplete/);
  });
});
