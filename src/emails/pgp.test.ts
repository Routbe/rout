// @vitest-environment node
import { describe, expect, it } from "vitest";
import * as openpgp from "openpgp";
import { buildInnerMime, encryptMailEntity, fetchWkdKey, validateRecipientKey, wkdHash, wkdUrls } from "./pgp";
import { buildMimeMessage } from "./mime";

async function keypair(email: string) {
  return openpgp.generateKey({
    type: "ecc", curve: "ed25519Legacy",
    userIDs: [{ name: "Test", email }], format: "armored",
  });
}

describe("WKD discovery", () => {
  it("hashes the local part per spec (known vector)", async () => {
    // draft-ietf-openpgp-webkey-service example: "Joe.Doe" -> iy9q119eutrkn8s1mk4r39qejnbu3n5q
    expect(await wkdHash("Joe.Doe")).toBe("iy9q119eutrkn8s1mk4r39qejnbu3n5q");
  });
  it("builds advanced then direct HTTPS URLs", async () => {
    const urls = await wkdUrls("joe.doe@example.org");
    expect(urls[0]).toContain("https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/");
    expect(urls[1]).toContain("https://example.org/.well-known/openpgpkey/hu/");
    expect(urls[0]).toContain("?l=joe.doe");
  });
  it("404 on both methods means no key published (null, not an error)", async () => {
    const fetchFn = async () => new Response(null, { status: 404 });
    expect(await fetchWkdKey("a@example.org", fetchFn)).toBeNull();
  });
  it("server error is an error, never a silent plaintext downgrade signal", async () => {
    const fetchFn = async () => new Response("boom", { status: 500 });
    await expect(fetchWkdKey("a@example.org", fetchFn)).rejects.toThrow(/WKD/);
  });
});

describe("recipient key validation + PGP/MIME encryption", () => {
  it("encrypts subject/body/attachment; only the key holder can read them", async () => {
    const { privateKey, publicKey } = await keypair("member@example.org");
    const entity = await encryptMailEntity({
      to: "member@example.org", subject: "Je code is 123456",
      text: "code 123456", html: "<p>code 123456</p>",
      attachments: [{ name: "a.txt", contentBase64: btoa("bijlage"), contentType: "text/plain" }],
    }, publicKey);
    expect(entity.contentType).toContain('multipart/encrypted; protocol="application/pgp-encrypted"');
    expect(entity.body).not.toContain("123456");
    expect(entity.body).toContain("Version: 1");
    const armored = entity.body.match(/-----BEGIN PGP MESSAGE-----[\s\S]*?-----END PGP MESSAGE-----/)![0];
    const { data } = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: armored }),
      decryptionKeys: await openpgp.readPrivateKey({ armoredKey: privateKey }),
    });
    expect(String(data)).toContain("Subject: Je code is 123456");
    expect(String(data)).toContain(btoa("code 123456"));
  });
  it("outer MIME carries no plaintext subject or body", async () => {
    const { publicKey } = await keypair("member@example.org");
    const entity = await encryptMailEntity(
      { to: "member@example.org", subject: "geheim onderwerp", text: "geheim", html: "<p>geheim</p>" },
      publicKey,
    );
    const msg = buildMimeMessage({
      from: { name: "ROUT", email: "auth@rout.be" }, to: "member@example.org",
      replyTo: { email: "hallo@rout.be" }, subject: "ROUT",
      html: "", text: "", messageId: "<x@rout.be>", entityRefId: "y",
      encryptedEntity: entity,
    });
    expect(msg).toContain("Subject: ROUT");
    expect(msg).not.toContain("geheim");
    expect(msg).toContain("application/pgp-encrypted");
  });
  it("refuses a key whose user ID is someone else", async () => {
    const { publicKey } = await keypair("other@example.org");
    await expect(validateRecipientKey(publicKey, "member@example.org")).rejects.toThrow(/does not match/);
    await expect(encryptMailEntity(
      { to: "member@example.org", subject: "s", text: "t", html: "h" }, publicKey,
    )).rejects.toThrow(/does not match/);
  });
  it("refuses garbage key material", async () => {
    await expect(validateRecipientKey("not a key", "member@example.org")).rejects.toThrow();
  });
  it("inner MIME strips CR/LF from the protected subject", () => {
    const inner = buildInnerMime({ to: "a@b.example", subject: "x\r\nBcc: evil@example", text: "t", html: "h" });
    expect(inner).not.toContain("\r\nBcc:");
  });
});
