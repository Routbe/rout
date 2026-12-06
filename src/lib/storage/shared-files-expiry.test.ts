// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ sql: vi.fn(), sign: vi.fn() }));
vi.mock("@/lib/neon", () => ({ sql: mocks.sql }));
vi.mock("./s3.server", () => ({ presignedGetUrl: mocks.sign }));
import { resolveSharedFile } from "./shared-files.server";
const now = Date.UTC(2026, 11, 6, 8, 0, 0);
const signed = (ttl: number, delay = 0) => `https://storage.example/file?X-Amz-Date=20261206T0800${String(delay).padStart(2, "0")}Z&X-Amz-Expires=${ttl}`;
describe("shared file signed expiry", () => {
  beforeEach(() => {
    vi.clearAllMocks(); vi.spyOn(Date, "now").mockReturnValue(now);
    mocks.sign.mockImplementation(async (_bucket: string, _key: string, ttl: number) => signed(ttl));
  });
  afterEach(() => vi.restoreAllMocks());
  const row = (remaining: number) => mocks.sql.mockResolvedValue([{ bucket_key: "private/file", expires_at: new Date(now + remaining).toISOString() }]);
  it("caps access at the remaining whole seconds instead of five extra minutes", async () => {
    row(42_500);
    expect(await resolveSharedFile("share")).toEqual({ url: signed(42) });
    expect(mocks.sign).toHaveBeenCalledWith("client", "private/file", 42);
  });
  it("keeps the five-minute maximum for long-lived shares", async () => {
    row(600_000); await resolveSharedFile("share");
    expect(mocks.sign).toHaveBeenCalledWith("client", "private/file", 300);
  });
  it.each([0, -1000, 999])("issues no signature with %i ms remaining", async (remaining) => {
    row(remaining); expect(await resolveSharedFile("share")).toEqual({ expired: true });
    expect(mocks.sign).not.toHaveBeenCalled();
  });
  it("refuses a signature whose signing delay would extend expiry", async () => {
    row(42_500); mocks.sign.mockResolvedValue(signed(42, 2));
    expect(await resolveSharedFile("share")).toEqual({ expired: true });
  });
  it("fails closed for invalid expiry or malformed signature", async () => {
    mocks.sql.mockResolvedValue([{ bucket_key: "private/file", expires_at: "invalid" }]);
    expect(await resolveSharedFile("share")).toEqual({ expired: true });
    row(42_500); mocks.sign.mockResolvedValue("https://storage.example/file");
    expect(await resolveSharedFile("share")).toEqual({ expired: true });
  });
});