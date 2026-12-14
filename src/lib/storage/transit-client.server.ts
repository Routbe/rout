/**
 * OpenBao Transit client for storage envelope keys. Server-only.
 * Configuration is explicit and fail-closed: without OPENBAO_ADDR +
 * OPENBAO_TOKEN the Infomaniak storage provider refuses every write
 * rather than storing plaintext. The token is never logged.
 *
 * Note: PR #95 (OpenBao Transit KEK) introduces the general Transit
 * client; this storage-scoped client converges onto it when both land.
 */
import type { TransitClient } from "./envelope";

type Env = Record<string, string | undefined>;

export function transitConfigured(env: Env): boolean {
  return Boolean(env["OPENBAO_ADDR"]?.trim() && env["OPENBAO_TOKEN"]);
}

export function openBaoTransitClient(env: Env = process.env): TransitClient {
  const addr = env["OPENBAO_ADDR"]?.trim().replace(/\/$/, "");
  const token = env["OPENBAO_TOKEN"];
  const keyName = env["OPENBAO_TRANSIT_KEY"]?.trim() || "rout-storage";
  if (!addr || !token) throw new Error("OpenBao Transit is not configured (OPENBAO_ADDR/OPENBAO_TOKEN)");
  let url: URL;
  try { url = new URL(addr); } catch { throw new Error("OPENBAO_ADDR is not a URL"); }
  const privateHttp = url.protocol === "http:" &&
    /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(url.hostname);
  if (url.protocol !== "https:" && !privateHttp) throw new Error("OPENBAO_ADDR must be HTTPS or private HTTP");
  if (!/^[a-z0-9][a-z0-9-_]*$/i.test(keyName)) throw new Error("OPENBAO_TRANSIT_KEY is invalid");

  async function call(op: "encrypt" | "decrypt", body: Record<string, string>): Promise<Record<string, string>> {
    const res = await fetch(`${addr}/v1/transit/${op}/${encodeURIComponent(keyName)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Vault-Token": token! },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`OpenBao Transit ${op} refused (${res.status})`);
    const json = (await res.json().catch(() => null)) as { data?: Record<string, string> } | null;
    if (!json?.data) throw new Error(`OpenBao Transit ${op} returned no data`);
    return json.data;
  }

  return {
    async wrapDek(dekBase64) {
      const data = await call("encrypt", { plaintext: dekBase64 });
      if (!data["ciphertext"]) throw new Error("OpenBao Transit encrypt returned no ciphertext");
      return data["ciphertext"];
    },
    async unwrapDek(wrapped) {
      const data = await call("decrypt", { ciphertext: wrapped });
      if (!data["plaintext"]) throw new Error("OpenBao Transit decrypt returned no plaintext");
      return data["plaintext"];
    },
  };
}
