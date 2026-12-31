// @vitest-environment node
import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { databaseTlsOptions } from "@/shared/platform/db-tls";
import { TEST_CA_PEM, TEST_CLIENT_CERT_PEM } from "../test/db-tls-fixture";

const URL_OK = "postgresql://rout_app@postgres.rout.internal:5432/rout";
const testKeyPem = () =>
  generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({
    type: "pkcs8",
    format: "pem",
  }) as string;

describe("database TLS gate", () => {
  it("keeps today's require behaviour while no DATABASE_TLS_* name is set", () => {
    expect(databaseTlsOptions({}, URL_OK)).toBe("require");
    expect(
      databaseTlsOptions(
        {
          DATABASE_TLS_CA_PEM: "  ",
          DATABASE_TLS_CERT_PEM: "",
          DATABASE_TLS_KEY_PEM: undefined,
          DATABASE_TLS_SERVERNAME: "",
        },
        "postgresql://rout_app@ep-test.neon.tech/db?sslmode=require",
      ),
    ).toBe("require");
  });

  it("switches to verify-full against the internal CA once it is configured", () => {
    const options = databaseTlsOptions({ DATABASE_TLS_CA_PEM: TEST_CA_PEM }, URL_OK);
    expect(options).toEqual({ ca: TEST_CA_PEM, rejectUnauthorized: true });
  });

  it("accepts a CA bundle so rotation can overlap old and new roots", () => {
    const options = databaseTlsOptions(
      { DATABASE_TLS_CA_PEM: `${TEST_CA_PEM}\n${TEST_CA_PEM}` },
      URL_OK,
    );
    expect(options).not.toBe("require");
    if (typeof options === "object") expect(options.ca).toContain("BEGIN CERTIFICATE");
  });

  it("accepts the single-line escaped PEM form env files require", () => {
    const escaped = TEST_CA_PEM.replaceAll("\n", "\\n");
    expect(databaseTlsOptions({ DATABASE_TLS_CA_PEM: escaped }, URL_OK)).toEqual({
      ca: TEST_CA_PEM,
      rejectUnauthorized: true,
    });
  });

  it("refuses partial configuration instead of downgrading", () => {
    expect(() => databaseTlsOptions({ DATABASE_TLS_CERT_PEM: TEST_CLIENT_CERT_PEM })).toThrow(
      /database_tls_ca_required/,
    );
    expect(() => databaseTlsOptions({ DATABASE_TLS_SERVERNAME: "postgres.rout.internal" })).toThrow(
      /database_tls_ca_required/,
    );
    expect(() =>
      databaseTlsOptions({ DATABASE_TLS_CA_PEM: TEST_CA_PEM, DATABASE_TLS_CERT_PEM: TEST_CLIENT_CERT_PEM }),
    ).toThrow(/database_tls_client_pair_incomplete/);
    expect(() =>
      databaseTlsOptions({ DATABASE_TLS_CA_PEM: TEST_CA_PEM, DATABASE_TLS_KEY_PEM: testKeyPem() }),
    ).toThrow(/database_tls_client_pair_incomplete/);
  });

  it("refuses an invalid, non-CA or out-of-validity CA without echoing it", () => {
    for (const ca of ["not a pem", `${TEST_CA_PEM}\ngarbage`, TEST_CLIENT_CERT_PEM]) {
      expect(() => databaseTlsOptions({ DATABASE_TLS_CA_PEM: ca }, URL_OK)).toThrow(
        /database_tls_ca_invalid/,
      );
    }
    expect(() =>
      databaseTlsOptions({ DATABASE_TLS_CA_PEM: TEST_CA_PEM }, URL_OK, new Date("2040-01-01T00:00:00Z")),
    ).toThrow(/database_tls_ca_invalid/);
    expect(() =>
      databaseTlsOptions({ DATABASE_TLS_CA_PEM: TEST_CA_PEM }, URL_OK, new Date("2020-01-01T00:00:00Z")),
    ).toThrow(/database_tls_ca_invalid/);
    try {
      databaseTlsOptions({ DATABASE_TLS_CA_PEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----" }, URL_OK);
      expect.unreachable();
    } catch (error) {
      expect(String(error)).not.toContain("AAAA");
    }
  });

  it("adds mTLS client credentials only as a complete pair", () => {
    const key = testKeyPem();
    const options = databaseTlsOptions(
      {
        DATABASE_TLS_CA_PEM: TEST_CA_PEM,
        DATABASE_TLS_CERT_PEM: TEST_CLIENT_CERT_PEM,
        DATABASE_TLS_KEY_PEM: key,
      },
      URL_OK,
    );
    expect(options).toEqual({
      ca: TEST_CA_PEM,
      cert: TEST_CLIENT_CERT_PEM,
      key: key.trim(),
      rejectUnauthorized: true,
    });
    expect(() =>
      databaseTlsOptions(
        { DATABASE_TLS_CA_PEM: TEST_CA_PEM, DATABASE_TLS_CERT_PEM: TEST_CA_PEM, DATABASE_TLS_KEY_PEM: key },
        URL_OK,
      ),
    ).toThrow(/database_tls_cert_invalid/);
    expect(() =>
      databaseTlsOptions(
        {
          DATABASE_TLS_CA_PEM: TEST_CA_PEM,
          DATABASE_TLS_CERT_PEM: TEST_CLIENT_CERT_PEM,
          DATABASE_TLS_KEY_PEM: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
        },
        URL_OK,
      ),
    ).toThrow(/database_tls_key_invalid/);
  });

  it("validates the expected server name strictly", () => {
    const options = databaseTlsOptions(
      { DATABASE_TLS_CA_PEM: TEST_CA_PEM, DATABASE_TLS_SERVERNAME: "Postgres.ROUT.internal" },
      URL_OK,
    );
    expect(options).not.toBe("require");
    if (typeof options === "object") expect(options.servername).toBe("postgres.rout.internal");
    for (const name of ["*.rout.internal", "postgres.rout.internal:5432", "https://postgres.rout.internal", "10.0.0.5", "postgres..internal"]) {
      expect(() =>
        databaseTlsOptions({ DATABASE_TLS_CA_PEM: TEST_CA_PEM, DATABASE_TLS_SERVERNAME: name }, URL_OK),
      ).toThrow(/database_tls_servername_invalid/);
    }
  });

  it("refuses URL TLS settings that conflict with the configured CA", () => {
    const env = { DATABASE_TLS_CA_PEM: TEST_CA_PEM };
    expect(databaseTlsOptions(env, `${URL_OK}?sslmode=verify-full`)).not.toBe("require");
    for (const query of [
      "sslmode=disable",
      "sslmode=prefer",
      "sslmode=require",
      "sslmode=verify-ca",
      "sslmode=verify-full&sslmode=require",
      "sslrootcert=/tmp/ca.pem",
      "sslcert=/tmp/client.pem&sslkey=/tmp/client.key",
    ]) {
      expect(() => databaseTlsOptions(env, `${URL_OK}?${query}`)).toThrow(/database_tls_url_conflict/);
    }
  });
});
