import { describe, expect, it } from "vitest";
import { PERSONAL_UPLOAD_URL_TTL_SECONDS, uploadUrlTtlSeconds, WORKSPACE_UPLOAD_URL_TTL_SECONDS } from "./upload-rules";

describe("upload capability lifetime", () => {
  it("limits a workspace upload URL to 30 seconds after the membership check", () => {
    expect(WORKSPACE_UPLOAD_URL_TTL_SECONDS).toBe(30);
    expect(uploadUrlTtlSeconds("workspace")).toBe(30);
  });

  it("keeps the existing five-minute personal upload lifetime", () => {
    expect(PERSONAL_UPLOAD_URL_TTL_SECONDS).toBe(300);
    expect(uploadUrlTtlSeconds("user")).toBe(300);
  });
});
