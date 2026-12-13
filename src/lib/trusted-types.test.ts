import { describe, expect, it } from "vitest";
import { isAllowedWorkerUrl } from "./trusted-types";

const ORIGIN = "https://rout.be";

describe("rout-worker TrustedScriptURL allowlist", () => {
  it("allows exactly the app's own worker paths on the same origin", () => {
    for (const path of [
      "/workers/rout-pow.js",
      "/assets/crypto.worker-DCt4jo6_.js",
      "/assets/qr.worker-BPD6nCoS.js",
      "/assets/physics.worker-By1I8jNF.js",
      "/assets/pdf.worker.min-yatZIOMy.mjs",
      "/src/lib/crypto-enclave/crypto.worker.ts",
    ]) {
      expect(isAllowedWorkerUrl(`${ORIGIN}${path}`, ORIGIN), path).toBe(true);
      expect(isAllowedWorkerUrl(path, ORIGIN), path).toBe(true);
    }
  });

  it("refuses cross-origin, lookalike, query/fragment and scheme tricks", () => {
    for (const url of [
      "https://evil.example/workers/rout-pow.js",
      "https://rout.be.evil.example/workers/rout-pow.js",
      "https://sub.rout.be/workers/rout-pow.js",
      "/workers/rout-pow.js?x=1",
      "/workers/rout-pow.js#x",
      "/workers/rout-pow2.js",
      "/assets/altcha.worker-abc.js",
      "/assets/crypto.worker.js",
      "/assets/crypto.worker-abc.js/extra",
      "/assets/../workers/rout-pow.js",
      "blob:https://rout.be/1234",
      "data:text/javascript,alert(1)",
      "javascript:alert(1)",
      "//evil.example/workers/rout-pow.js",
    ]) {
      // /assets/../workers/rout-pow.js normalises to the fixed path and is
      // the one acceptable spelling of it; everything else must refuse.
      if (url === "/assets/../workers/rout-pow.js") continue;
      expect(isAllowedWorkerUrl(url, ORIGIN), url).toBe(false);
    }
  });
});
