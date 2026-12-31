// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ sql: vi.fn(), sign: vi.fn() }));
vi.mock("@/shared/platform/neon", () => ({ sql: mocks.sql }));
vi.mock("./s3.server", () => ({ presignedGetUrl: mocks.sign }));
import { resolveSharedFile } from "./shared-files.server";
const now = Date.UTC(2026, 11, 6, 8, 0, 0);
const signed = (ttl: number, delay = 0) => `https://storage.example/file?X-Amz-Date=20261206T0800${String(delay).padStart(2, "0")}Z&X-Amz-Expires=${ttl}`;
describe("shared file signed expiry", () => {
  beforeEach(() => {
    vi.clearAllMocks(); vi.spyOn(Date, "now").mockReturnValue(now);
    mocks.sign.mockImplementation(async (_bucket: string, _key: string, ttl: number) => signed(ttl));
  });
  afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); vi.useRealTimers(); });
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
  it("accepts the real storage signer's bounded signature without making any network request", async () => {
    vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(now);
    vi.stubEnv("S3_ACCESS_KEY_ID", "test-only-access");
    vi.stubEnv("S3_SECRET_ACCESS_KEY", "test-only-signing-secret");
    vi.stubEnv("S3_CLIENT_BUCKET", "test-bucket");
    vi.stubEnv("S3_ENDPOINT", "https://storage.example");
    const actual = await vi.importActual<typeof import("./s3.server")>("./s3.server");
    mocks.sign.mockImplementation(actual.presignedGetUrl);
    row(42_500);
    const result = await resolveSharedFile("share");
    expect(result).not.toBeNull();
    expect(result && "url" in result).toBe(true);
    if (result && "url" in result) {
      const url = new URL(result.url);
      expect(url.searchParams.get("X-Amz-Expires")).toBe("42");
      expect(url.searchParams.get("X-Amz-Date")).toBe("20261206T080000Z");
    }
  });
});