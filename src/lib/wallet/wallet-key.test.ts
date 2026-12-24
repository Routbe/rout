import { describe, expect, it } from "vitest";
import { appleKeyPassJson, appleNfcConfig, googleKeySaveClaims, PASS_TYPE_RULES, passTypeSpace, smartTapConfig } from "./wallet-key";
import { totpAt, verifyWalletKeyQr, verifyWalletKeyToken, walletKeyIssuanceReady, walletKeyPayload, walletKeyQrNonce, walletKeySerials } from "./wallet-key.server";

const SECRET = "x".repeat(40);
const V1 = { v1: SECRET };
const SECRET2 = "y".repeat(40);
const BOTH = { v1: SECRET, v2: SECRET2 };

describe("three separate Wallet passes", () => {
  it("only the key transmits NFC, only the profile cards show a fixed QR, only the key rotates", () => {
    expect(PASS_TYPE_RULES.PUBLIC_PROFILE).toEqual({ qr: true, nfc: false, rotatingQr: false });
    expect(PASS_TYPE_RULES.STEALTH).toEqual({ qr: true, nfc: false, rotatingQr: false });
    expect(PASS_TYPE_RULES.SMART_TAP_KEY).toEqual({ qr: false, nfc: true, rotatingQr: true });
    expect([passTypeSpace("PUBLIC_PROFILE"), passTypeSpace("STEALTH"), passTypeSpace("SMART_TAP_KEY")]).toEqual(["root", "alias", null]);
  });

  it("the Google key has Smart Tap, no fixed barcode and no handle, name or profile link", async () => {
    const key = (await walletKeyPayload("user-1", V1, 1_700_000_000_000))!;
    const c = googleKeySaveClaims(key, { issuerId: "3388", serviceAccountEmail: "sa@x", origins: ["https://rout.be"], logoUrl: "https://rout.be/logo.png", smartTap: { redemptionIssuerId: "3388" } });
    const [klass, obj] = [c.payload.loyaltyClasses[0]!, c.payload.loyaltyObjects[0]!];
    expect(klass.enableSmartTap).toBe(true);
    expect(klass.redemptionIssuers).toEqual(["3388"]);
    expect(obj.smartTapRedemptionValue).toBe(key.token);
    expect("barcode" in obj).toBe(false);
    expect(JSON.stringify(obj)).not.toMatch(/rout\.be\/@|\/u\/|user-1/);
  });

  it("the Google key QR is rotated by Google every 60 s as an 8-digit code, never a web link", async () => {
    const key = (await walletKeyPayload("user-1", V1))!;
    const c = googleKeySaveClaims(key, { issuerId: "3388", serviceAccountEmail: "sa@x", origins: ["https://rout.be"], logoUrl: "https://rout.be/logo.png", smartTap: { redemptionIssuerId: "3388" } });
    const rb = c.payload.loyaltyObjects[0]!.rotatingBarcode!;
    expect(rb.valuePattern).toBe(`rout:wk:${key.totp!.keyId}:{totp_value_0}`);
    expect(rb.totpDetails.periodMillis).toBe("60000");
    expect(rb.totpDetails.parameters[0]!.valueLength).toBe(8);
    expect(rb.totpDetails.parameters[0]!.key).toMatch(/^[0-9a-f]{40}$/);
  });

  it("TOTP matches RFC 6238 (SHA-1, 8 digits)", async () => {
    // RFC 6238 test secret "12345678901234567890"; T = 59 s with a 30 s step is counter 1.
    expect(await totpAt("3132333435363738393031323334353637383930", 1, 8)).toBe("94287082");
  });

  it("a scanned key code is accepted in its minute and the next, then refused", async () => {
    const key = (await walletKeyPayload("user-1", V1))!;
    const now = 1_700_000_030_000;
    const step = Math.floor(now / 60_000);
    const code = await totpAt(key.totp!.secretHex, step);
    const qr = `rout:wk:${key.totp!.keyId}:${code}`;
    expect(await verifyWalletKeyQr(qr, V1, now)).toEqual({ ok: true, keyId: key.totp!.keyId, step, version: 1, serial: key.serial });
    expect((await verifyWalletKeyQr(qr, V1, now + 60_000)).ok).toBe(true);
    expect((await verifyWalletKeyQr(qr, V1, now + 120_000)).ok).toBe(false);
    expect((await verifyWalletKeyQr(qr, { v1: SECRET2 }, now)).ok).toBe(false);
    expect((await verifyWalletKeyQr(`https://rout.be/${code}`, V1, now)).ok).toBe(false);
    expect(await walletKeyQrNonce(key.totp!.keyId, step)).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });

  it("the Apple key carries the VAS nfc dictionary and no barcodes", async () => {
    const key = (await walletKeyPayload("user-1", V1))!;
    const p = appleKeyPassJson(key, { passTypeId: "pass.be.rout", teamId: "T" }, { encryptionPublicKey: "k" });
    expect(p.nfc.message).toBe(key.token);
    expect(new TextEncoder().encode(p.nfc.message).length).toBeLessThanOrEqual(64);
    expect("barcodes" in p).toBe(false);
  });

  it("re-issuing gives a new token for the same key, and tokens verify only with the secret", async () => {
    const a = (await walletKeyPayload("user-1", V1, 1_000_000))!;
    const b = (await walletKeyPayload("user-1", V1, 2_000_000))!;
    expect(a.serial).toBe(b.serial);
    expect(a.token).not.toBe(b.token);
    expect((await verifyWalletKeyToken(a.token, V1)).ok).toBe(true);
    expect((await verifyWalletKeyToken(a.token, { v1: SECRET2 })).ok).toBe(false);
    expect((await verifyWalletKeyToken(a.token.slice(0, -1) + (a.token.endsWith("A") ? "B" : "A"), V1)).ok).toBe(false);
  });

  it("the key serial is unlinkable to the account id and missing secrets give no key", async () => {
    const k = (await walletKeyPayload("user-1", V1))!;
    expect(k.serial).not.toContain("user-1");
    expect(await walletKeyPayload("user-1", { v1: "short" })).toBeNull();
    expect(await walletKeyPayload("user-1", {})).toBeNull();
  });

  it("Smart Tap and Apple NFC stay off until their approvals are configured", () => {
    expect(smartTapConfig({})).toBeNull();
    expect(smartTapConfig({ GOOGLE_WALLET_SMART_TAP_ISSUER_ID: "3388000000022" })).toEqual({ redemptionIssuerId: "3388000000022" });
    expect(appleNfcConfig({ APPLE_WALLET_NFC_PUBLIC_KEY: "short" })).toBeNull();
  });
});

describe("dual-verify secret rotation (v1 issued, v2 new/reissued)", () => {
  it("new issuance is v2 only once the v2 secret exists: versioned serial, NFC token and TOTP QR", async () => {
    const key = (await walletKeyPayload("user-1", BOTH, 1_700_000_000_000))!;
    expect(key.version).toBe(2);
    expect(key.serial).toMatch(/^key2_[0-9a-f]{16}$/);
    expect(key.token).toMatch(/^rk2\.[0-9a-f]{16}\.[0-9a-z]+\.[A-Za-z0-9_-]{27}$/);
    expect(new TextEncoder().encode(key.token).length).toBeLessThanOrEqual(64);
    const c = googleKeySaveClaims(key, { issuerId: "3388", serviceAccountEmail: "sa@x", origins: ["https://rout.be"], logoUrl: "https://rout.be/logo.png", smartTap: { redemptionIssuerId: "3388" } });
    expect(c.payload.loyaltyObjects[0]!.id).toBe(`3388.${key.serial}`);
    expect(c.payload.loyaltyObjects[0]!.rotatingBarcode!.valuePattern).toBe(`rout:wk2:${key.totp!.keyId}:{totp_value_0}`);
    const p = appleKeyPassJson(key, { passTypeId: "pass.be.rout", teamId: "T" }, { encryptionPublicKey: "k" });
    expect(p.serialNumber).toBe(key.serial);
    expect(p.nfc.message).toBe(key.token);
    // Reissue (next generation) is v2 too, with a fresh key id.
    const reissued = (await walletKeyPayload("user-1", BOTH, 1_700_000_000_000, 1))!;
    expect(reissued.version).toBe(2);
    expect(reissued.serial).not.toBe(key.serial);
  });

  it("already-issued v1 passes keep verifying and looking up after v2 is configured", async () => {
    const old = (await walletKeyPayload("user-1", V1, 1_700_000_000_000))!;
    expect(old.version).toBe(1);
    expect(old.serial).toMatch(/^key_[0-9a-f]{16}$/);
    expect(await verifyWalletKeyToken(old.token, BOTH)).toMatchObject({ ok: true, version: 1, serial: old.serial });
    const now = 1_700_000_030_000;
    const step = Math.floor(now / 60_000);
    const qr = `rout:wk:${old.totp!.keyId}:${await totpAt(old.totp!.secretHex, step)}`;
    expect(await verifyWalletKeyQr(qr, BOTH, now)).toEqual({ ok: true, keyId: old.totp!.keyId, step, version: 1, serial: old.serial });
    // Lookup/freeze covers both serials, issuance version first.
    const fresh = (await walletKeyPayload("user-1", BOTH, 1_700_000_000_000))!;
    expect(await walletKeySerials("user-1", BOTH)).toEqual([fresh.serial, old.serial]);
    expect(await walletKeySerials("user-1", V1)).toEqual([old.serial]);
  });

  it("v2 artefacts verify only as v2, and relabelling or tampering across versions fails", async () => {
    const key = (await walletKeyPayload("user-1", BOTH, 1_700_000_000_000))!;
    expect(await verifyWalletKeyToken(key.token, BOTH)).toMatchObject({ ok: true, version: 2, serial: key.serial });
    const now = 1_700_000_030_000;
    const step = Math.floor(now / 60_000);
    const code = await totpAt(key.totp!.secretHex, step);
    expect(await verifyWalletKeyQr(`rout:wk2:${key.totp!.keyId}:${code}`, BOTH, now)).toMatchObject({ ok: true, version: 2, serial: key.serial });
    // Version is bound into every artefact: swapping the prefix is tampering.
    expect((await verifyWalletKeyToken(key.token.replace(/^rk2\./, "rk1."), BOTH)).ok).toBe(false);
    expect((await verifyWalletKeyQr(`rout:wk:${key.totp!.keyId}:${code}`, BOTH, now)).ok).toBe(false);
    const old = (await walletKeyPayload("user-1", V1, 1_700_000_000_000))!;
    expect((await verifyWalletKeyToken(old.token.replace(/^rk1\./, "rk2."), BOTH)).ok).toBe(false);
    const oldCode = await totpAt(old.totp!.secretHex, step);
    expect((await verifyWalletKeyQr(`rout:wk2:${old.totp!.keyId}:${oldCode}`, BOTH, now)).ok).toBe(false);
    // Flipped MAC / digits and the wrong secret per version all fail.
    expect((await verifyWalletKeyToken(key.token.slice(0, -1) + (key.token.endsWith("A") ? "B" : "A"), BOTH)).ok).toBe(false);
    expect((await verifyWalletKeyQr(`rout:wk2:${key.totp!.keyId}:${code.slice(0, -1)}${code.endsWith("0") ? "1" : "0"}`, BOTH, now)).ok).toBe(false);
    expect((await verifyWalletKeyToken(key.token, { v1: SECRET, v2: "z".repeat(40) })).ok).toBe(false);
    expect((await verifyWalletKeyToken(old.token, { v2: SECRET2 })).ok).toBe(false);
    expect((await verifyWalletKeyQr(`rout:wk2:${key.totp!.keyId}:${code}`, V1, now)).ok).toBe(false);
    // Single-use markers are version-bound, so v1 and v2 codes never share a nonce.
    expect(await walletKeyQrNonce(key.totp!.keyId, step, 2)).not.toBe(await walletKeyQrNonce(key.totp!.keyId, step, 1));
  });

  it("a present-but-weak or identical v2 secret fails closed instead of minting v1", async () => {
    expect(walletKeyIssuanceReady(BOTH)).toBe(true);
    expect(walletKeyIssuanceReady(V1)).toBe(true);
    expect(walletKeyIssuanceReady({ v1: SECRET, v2: "short" })).toBe(false);
    expect(walletKeyIssuanceReady({ v1: SECRET, v2: SECRET })).toBe(false);
    expect(await walletKeyPayload("user-1", { v1: SECRET, v2: "short" })).toBeNull();
    expect(await walletKeyPayload("user-1", { v1: SECRET, v2: SECRET })).toBeNull();
    // Lookup still finds the issued v1 serial while issuance is refused.
    const old = (await walletKeyPayload("user-1", V1))!;
    expect(await walletKeySerials("user-1", { v1: SECRET, v2: "short" })).toEqual([old.serial]);
  });
});
