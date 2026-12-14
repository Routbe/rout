import { describe, expect, it } from "vitest";
import { resolveBucket, resolveStorageConfig, storageProvider } from "./s3.server";

const IK = {
  STORAGE_PROVIDER: "infomaniak",
  INFOMANIAK_S3_ACCESS_KEY_ID: "ik-id", INFOMANIAK_S3_SECRET_ACCESS_KEY: "ik-secret",
  INFOMANIAK_S3_ENDPOINT: "https://s3.gva2.infomaniak.cloud",
  INFOMANIAK_S3_REGION: "gva2",
  INFOMANIAK_S3_CLIENT_BUCKET: "rout-client", INFOMANIAK_S3_INTERNAL_BUCKET: "rout-internal",
  OPENBAO_ADDR: "https://bao.internal.example", OPENBAO_TOKEN: "t",
};
const SCW = { SCALEWAY_ACCESS_KEY: "scw-id", SCALEWAY_SECRET_KEY: "scw-secret", SCALEWAY_CLIENT_BUCKET: "scw-client" };

describe("storage provider selection (Scaleway exit)", () => {
  it("unset provider keeps legacy resolution", () => {
    expect(storageProvider({})).toBe("legacy");
    expect(resolveStorageConfig(SCW)?.source).toBe("scaleway");
  });
  it("infomaniak requires endpoint, region, credentials AND Transit", () => {
    expect(resolveStorageConfig(IK)).toMatchObject({ source: "infomaniak", region: "gva2" });
    for (const drop of ["INFOMANIAK_S3_ENDPOINT", "INFOMANIAK_S3_REGION",
      "INFOMANIAK_S3_ACCESS_KEY_ID", "OPENBAO_ADDR", "OPENBAO_TOKEN"] as const) {
      const env: Record<string, string> = { ...IK }; delete env[drop];
      expect(resolveStorageConfig(env), drop).toBeNull();
    }
  });
  it("infomaniak endpoint must be HTTPS on an Infomaniak host", () => {
    for (const endpoint of ["http://s3.gva2.infomaniak.cloud", "https://s3.fr-par.scw.cloud",
      "https://infomaniak.cloud.evil.example", "not-a-url"]) {
      expect(resolveStorageConfig({ ...IK, INFOMANIAK_S3_ENDPOINT: endpoint }), endpoint).toBeNull();
    }
  });
  it("infomaniak buckets never fall back to Scaleway buckets", () => {
    expect(resolveBucket({ ...IK, ...SCW }, "client")).toBe("rout-client");
    const env: Record<string, string> = { ...IK, ...SCW }; delete env["INFOMANIAK_S3_CLIENT_BUCKET"];
    expect(resolveBucket(env, "client")).toBeUndefined();
  });
  it("unknown provider fails closed; explicit scaleway ignores generic S3_*", () => {
    expect(storageProvider({ STORAGE_PROVIDER: "aws" })).toBe("invalid");
    expect(resolveStorageConfig({ STORAGE_PROVIDER: "aws", ...SCW })).toBeNull();
    const c = resolveStorageConfig({
      STORAGE_PROVIDER: "scaleway", ...SCW, S3_ACCESS_KEY_ID: "gen", S3_SECRET_ACCESS_KEY: "gen",
    });
    expect(c).toMatchObject({ accessKeyId: "scw-id", source: "scaleway" });
  });
});
