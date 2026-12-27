import { describe, expect, it } from "vitest";
import { bankingWebhookConfigured, verifyBankingWebhookSecret } from "./banking-webhook-auth";

const CURRENT = "current-banking-secret-0123456789";
const PREVIOUS = "previous-banking-secret-012345678";

describe("banking webhook dual-accept [CURRENT, PREVIOUS]", () => {
  it("accepts CURRENT with no overlap slot configured (unchanged behaviour)", () => {
    const env = { BANKING_WEBHOOK_SECRET: CURRENT };
    expect(bankingWebhookConfigured(env)).toBe(true);
    expect(verifyBankingWebhookSecret(CURRENT, env)).toBe(true);
    expect(verifyBankingWebhookSecret(PREVIOUS, env)).toBe(false);
  });

  it("accepts both CURRENT and PREVIOUS during the rotation overlap", () => {
    const env = {
      BANKING_WEBHOOK_SECRET: CURRENT,
      BANKING_WEBHOOK_SECRET_PREVIOUS: PREVIOUS,
    };
    expect(verifyBankingWebhookSecret(CURRENT, env)).toBe(true);
    expect(verifyBankingWebhookSecret(PREVIOUS, env)).toBe(true);
  });

  it("refuses PREVIOUS once the overlap slot is dropped", () => {
    const env = { BANKING_WEBHOOK_SECRET: CURRENT };
    expect(verifyBankingWebhookSecret(PREVIOUS, env)).toBe(false);
  });

  it("refuses unknown and empty presented secrets", () => {
    const env = {
      BANKING_WEBHOOK_SECRET: CURRENT,
      BANKING_WEBHOOK_SECRET_PREVIOUS: PREVIOUS,
    };
    expect(verifyBankingWebhookSecret("attacker-controlled-value-000", env)).toBe(false);
    expect(verifyBankingWebhookSecret("", env)).toBe(false);
  });

  it("fails closed when CURRENT is missing, even with PREVIOUS set", () => {
    const env = { BANKING_WEBHOOK_SECRET_PREVIOUS: PREVIOUS };
    expect(bankingWebhookConfigured(env)).toBe(false);
    expect(verifyBankingWebhookSecret(PREVIOUS, env)).toBe(false);
    expect(bankingWebhookConfigured({})).toBe(false);
    expect(verifyBankingWebhookSecret(CURRENT, {})).toBe(false);
  });

  it("fails closed when CURRENT is too short, even with a valid PREVIOUS", () => {
    const env = {
      BANKING_WEBHOOK_SECRET: "short",
      BANKING_WEBHOOK_SECRET_PREVIOUS: PREVIOUS,
    };
    expect(bankingWebhookConfigured(env)).toBe(false);
    expect(verifyBankingWebhookSecret("short", env)).toBe(false);
    expect(verifyBankingWebhookSecret(PREVIOUS, env)).toBe(false);
  });

  it("ignores a too-short PREVIOUS instead of accepting it as a weak credential", () => {
    const env = {
      BANKING_WEBHOOK_SECRET: CURRENT,
      BANKING_WEBHOOK_SECRET_PREVIOUS: "short",
    };
    expect(bankingWebhookConfigured(env)).toBe(true);
    expect(verifyBankingWebhookSecret(CURRENT, env)).toBe(true);
    expect(verifyBankingWebhookSecret("short", env)).toBe(false);
  });

  it("treats PREVIOUS == CURRENT as a no-op, not a second credential", () => {
    const env = {
      BANKING_WEBHOOK_SECRET: CURRENT,
      BANKING_WEBHOOK_SECRET_PREVIOUS: CURRENT,
    };
    expect(verifyBankingWebhookSecret(CURRENT, env)).toBe(true);
    expect(verifyBankingWebhookSecret(PREVIOUS, env)).toBe(false);
  });
});
