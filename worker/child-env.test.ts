import { test, expect } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { childEnv } from "./child-env";

const WORKER_ENV = {
  PATH: "/usr/bin:/bin",
  HOME: "/home/worker",
  TMPDIR: "/var/tmp",
  LANG: "nl_BE.UTF-8",
  OMNI_DATABASE_URL: "postgres://worker:secret@db.invalid/rout",
  OMNI_REALTIME_SECRET: "realtime-secret-value",
  SCALEWAY_ACCESS_KEY: "access-key-value",
  SCALEWAY_SECRET_KEY: "secret-key-value",
  CHROMIUM_PATH: "/usr/bin/chromium",
  LD_PRELOAD: "/tmp/evil.so",
  NODE_OPTIONS: "--require /tmp/evil.js",
  HTTPS_PROXY: "http://proxy.invalid:8080",
};

test("child env is an allowlist: no DB URL, secrets or loader hooks", () => {
  const env = childEnv(WORKER_ENV);
  expect(Object.keys(env).sort()).toEqual(["HOME", "LANG", "LC_ALL", "PATH", "TMPDIR", "TZ"]);
  expect(env.PATH).toBe("/usr/bin:/bin");
  expect(env.LANG).toBe("nl_BE.UTF-8");
  // Pinned to the writable tmpfs, never inherited.
  expect(env.HOME).toBe("/tmp");
  expect(env.TMPDIR).toBe("/tmp");
  const serialized = JSON.stringify(env);
  for (const leaked of ["secret", "postgres://", "evil", "proxy.invalid", "chromium"]) {
    expect(serialized).not.toContain(leaked);
  }
});

test("child env falls back when the worker env is empty", () => {
  const env = childEnv({});
  expect(env.PATH).toContain("/usr/bin");
  expect(env.HOME).toBe("/tmp");
  expect(env.TMPDIR).toBe("/tmp");
});

test("a spawned child really receives only the allowlisted variables", () => {
  const child = spawnSync(
    process.execPath,
    ["-e", "console.log(Object.keys(process.env).sort().join(','))"],
    { env: childEnv(WORKER_ENV), encoding: "utf8" },
  );
  expect(child.status).toBe(0);
  expect(child.stdout.trim()).toBe("HOME,LANG,LC_ALL,PATH,TMPDIR,TZ");
});

test("ffmpeg and Chromium spawns use the allowlist and the image ships it", () => {
  // Guard against regressing to inherited env at either spawn site, and
  // against the Dockerfile's explicit COPY list dropping the module.
  const read = (name: string) => readFileSync(join(import.meta.dir, name), "utf8");
  expect(read("media.ts")).toContain("env: childEnv()");
  expect(read("render.ts")).toContain("env: childEnv()");
  expect(read("Dockerfile")).toContain("worker/child-env.ts");
});
