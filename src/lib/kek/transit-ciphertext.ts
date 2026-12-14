/** Shared, dependency-free pieces of the OpenBao Transit integration. */

export class KekProviderError extends Error {
  constructor() {
    super("kek_provider_unavailable");
    this.name = "KekProviderError";
  }
}

const CIPHERTEXT_RE = /^vault:v([1-9][0-9]{0,9}):[A-Za-z0-9+/=_-]{16,4096}$/;

/** Key version inside a transit ciphertext string; refuses anything else. */
export function transitKeyVersion(ciphertext: string): number {
  const match = CIPHERTEXT_RE.exec(ciphertext);
  if (!match) throw new KekProviderError();
  return Number(match[1]);
}

export function isTransitCiphertext(value: string): boolean {
  return CIPHERTEXT_RE.test(value);
}
