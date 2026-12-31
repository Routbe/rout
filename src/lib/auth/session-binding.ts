/**
 * Context binding for sign-in sessions (S1, session-binding audit).
 *
 * A session is anchored to the context it was created in: the client IP
 * prefix (IPv4 /24, IPv6 /48 — mobile networks legitimately renumber inside
 * a prefix, hard IP binding would break them) and the user-agent family
 * (browser + OS, version-free so browser updates do not drift). Every
 * bridged request is classified against that anchor:
 *
 * - `ok`: same prefix and family;
 * - `soft`: only the network moved. Allowed (travel, carrier NAT), but the
 *   session is marked drifted and the member is notified once per episode;
 *   sensitive actions already demand a fresh step-up proof;
 * - `hard`: the browser/OS family changed, or the request context cannot be
 *   verified against a known anchor. Refused unless a fresh step-up proof
 *   re-anchors the session — a stolen cookie replayed from another browser
 *   is worthless, while the legitimate member just signs in again there.
 *
 * UA and IP are attacker-controlled signals, so this is detection and
 * friction, not sender-constraining; the cryptographic half is token
 * rotation with reuse detection (session-token-adapter.ts) plus the
 * passkey step-up. Pure and browser-safe.
 */
import { parseIp } from "@/shared/platform/client-ip";

export type SessionContext = {
  /** Canonical client IP, or null when no trusted edge header carried one. */
  ip: string | null;
  userAgent: string | null;
};

export type DriftVerdict = "ok" | "soft" | "hard";

/** Network identity of an address: IPv4 /24, IPv6 /48, null when unusable. */
export function ipPrefix(ip: string | null | undefined): string | null {
  if (!ip) return null;
  const bytes = parseIp(ip.trim());
  if (!bytes) return null;
  if (bytes.length === 4) return `${bytes[0]}.${bytes[1]}.${bytes[2]}.0/24`;
  // IPv4-mapped IPv6 is the IPv4 client (same rule as client-ip.ts).
  if (bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return `${bytes[12]}.${bytes[13]}.${bytes[14]}.0/24`;
  }
  const groups = [0, 1, 2].map((i) => ((bytes[i * 2]! << 8) | bytes[i * 2 + 1]!).toString(16));
  return `${groups.join(":")}::/48`;
}

/** Browser + OS family of a user agent; "unknown" when nothing matches. */
export function userAgentFamily(userAgent: string | null | undefined): string {
  const ua = String(userAgent ?? "");
  if (!ua) return "unknown";
  const os = /iPhone|iPad|iPod/.test(ua)
    ? "ios"
    : /Android/.test(ua)
      ? "android"
      : /Mac OS X|Macintosh/.test(ua)
        ? "macos"
        : /Windows/.test(ua)
          ? "windows"
          : /CrOS/.test(ua)
            ? "chromeos"
            : /Linux/.test(ua)
              ? "linux"
              : "other-os";
  const browser = /Edg\//.test(ua)
    ? "edge"
    : /OPR\/|Opera/.test(ua)
      ? "opera"
      : /Firefox\/|FxiOS/.test(ua)
        ? "firefox"
        : /CriOS|Chrome\//.test(ua)
          ? "chrome"
          : /Safari\//.test(ua)
            ? "safari"
            : "other-browser";
  return `${browser}/${os}`;
}

export type SessionAnchor = {
  /** HMAC of the anchor IP prefix (never the prefix itself at rest). */
  ipPrefixHash: string | null;
  uaFamily: string;
};

export type CurrentContext = {
  uaFamily: string;
  /** Keyed hash of the current IP prefix; null when unverifiable. */
  ipPrefixHash: string | null;
};

/** Classifies a request context against the anchor. */
export function classifyDrift(anchor: SessionAnchor, current: CurrentContext): DriftVerdict {
  if (current.uaFamily !== anchor.uaFamily) return "hard";
  if (anchor.ipPrefixHash === null) return "ok"; // created without a verifiable IP
  if (current.ipPrefixHash === null) return "hard"; // anchor known, request unverifiable
  return current.ipPrefixHash === anchor.ipPrefixHash ? "ok" : "soft";
}
