import { sql } from "@/shared/platform/neon";
import { agentError } from "./responses";
import {
  claimCodeHashInput,
  generateClaimCode,
  generateSandboxKey,
  isSandboxKey,
  normalizeClaimCode,
  sha256Hex,
  type SandboxAppSpec,
} from "./agent-sandbox";
import { boundKeyHashInput } from "./sandbox-dpop";
import { generateClaimToken, hashClaimToken } from "./agent-claims";
import { seedWorkspaceStudio } from "@/lib/workspace-studio";

/**
 * Account-less agent sandboxes (db/0202). Every state change goes through the
 * SECURITY DEFINER `rout_agent_sandbox_*` functions; this module only hashes
 * secrets and never logs them.
 */

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

function powSecret(): string {
  const s = process.env["POW_SECRET"] || process.env["BETTER_AUTH_SECRET"];
  if (!s || s.length < 32) throw new Error("pow_secret_missing");
  return s;
}

/** The registration challenge: the same scoped v2 proof-of-work as every other agent operation (scope "sandbox"). */
export async function issueChallenge() {
  const { issuePowChallenge } = await import("@/lib/pow/pow.server");
  // Registration sends the solution in the JSON body, not in the heavy-operation headers.
  return { ...(await issuePowChallenge("sandbox")), send_as: { body: { challenge: "<challenge>", solution: "<solution>" } } };
}

export type SandboxLane = "anonymous" | "pow";

/** Egress bucket of a request: recognised provider ranges from the operator's CIDR list, else strict. */
export async function egressBucketFor(ip: string) {
  const { classifyEgress, parseCidrList } = await import("./egress-bucket");
  return classifyEgress(ip, parseCidrList(process.env["ROUT_AGENT_PROVIDER_EGRESS_CIDRS"]));
}

/** Keyed network bucket identity shared by quota and idempotency scope (db/0314). */
export async function networkBucketFor(ip: string): Promise<string> {
  const { agentNetworkKey } = await import("@/lib/qa/privacy-keys.server");
  return agentNetworkKey(ip);
}

/**
 * Register a sandbox in the anonymous quarantine lane (no proof-of-work) or
 * the optional PoW lane (higher quota). `jkt` = RFC 7638 thumbprint of the
 * agent's DPoP key when it registered with a proof: the key is then stored
 * as SHA-256(key + "." + jkt) and only opens with a matching proof
 * (sandbox-dpop.ts). Quota counts live unclaimed sandboxes per network
 * bucket in the database (db/0314); this module only hashes secrets.
 */
export async function registerSandbox(input: {
  lane: SandboxLane;
  challenge?: string;
  solution?: string;
  agentName: string;
  ip: string;
  jkt?: string;
}) {
  let powHash: string | null = null;
  if (input.lane === "pow") {
    const { verifyPow } = await import("@/lib/pow/pow");
    const check = await verifyPow(powSecret(), "sandbox", input.challenge ?? "", input.solution ?? "", Math.floor(Date.now() / 1000));
    if (!check.ok) throw new Error(`challenge_${check.reason}`);
    powHash = await sha256Hex(input.challenge ?? "");
  }
  const key = generateSandboxKey(rnd);
  const [networkBucket, egressBucket] = await Promise.all([networkBucketFor(input.ip), egressBucketFor(input.ip)]);
  const keyHash = await sha256Hex(input.jkt ? boundKeyHashInput(key, input.jkt) : key);
  const rows = (await sql`select sandbox_id, expires_at from public.rout_agent_sandbox_register_v2(
      ${keyHash}, ${powHash}, ${networkBucket}, ${egressBucket}, ${input.lane}, ${input.agentName})`) as Array<{ sandbox_id: string; expires_at: string }>;
  const row = rows[0];
  if (!row) throw new Error("register_failed");
  return {
    sandboxKey: key,
    keyHash,
    sandboxId: row.sandbox_id,
    expiresAt: row.expires_at,
    tokenType: input.jkt ? ("DPoP" as const) : ("Bearer" as const),
    lane: input.lane,
    egressBucket,
  };
}

export type IdempotencyClaim =
  | { state: "claimed" }
  | { state: "completed"; sandboxId: string | null; workspaceId: string | null; slug: string | null; expiresAt: string }
  | { state: "conflict" }
  | { state: "in_progress" };

/**
 * Atomically claim an Idempotency-Key for one logical operation (db/0314).
 * Only hashes reach the database; the scope binds the key to this actor
 * bucket so another network's key never collides or replays.
 */
export async function claimIdempotency(input: {
  actorBucket: string;
  key: string;
  operation: string;
  body: unknown;
}): Promise<{ claim: IdempotencyClaim; scopeHash: string; keyHash: string }> {
  const { idempotencyKeyInput, idempotencyRequestInput, idempotencyScopeInput } = await import("./idempotency");
  const [scopeHash, keyHash, requestHash] = await Promise.all([
    sha256Hex(idempotencyScopeInput(input.actorBucket)),
    sha256Hex(idempotencyKeyInput(input.key)),
    sha256Hex(idempotencyRequestInput(input.operation, input.body)),
  ]);
  const rows = (await sql`select state, sandbox_id, workspace_id, slug, expires_at
      from public.rout_agent_idempotency_claim(${scopeHash}, ${keyHash}, ${requestHash})`) as Array<{
    state: string; sandbox_id: string | null; workspace_id: string | null; slug: string | null; expires_at: string | null;
  }>;
  const row = rows[0];
  if (!row) throw new Error("idempotency_failed");
  const claim: IdempotencyClaim =
    row.state === "completed"
      ? { state: "completed", sandboxId: row.sandbox_id, workspaceId: row.workspace_id, slug: row.slug, expiresAt: row.expires_at ?? "" }
      : row.state === "conflict"
        ? { state: "conflict" }
        : row.state === "in_progress"
          ? { state: "in_progress" }
          : { state: "claimed" };
  return { claim, scopeHash, keyHash };
}

export async function completeIdempotency(scopeHash: string, keyHash: string, result: {
  sandboxId: string; workspaceId: string | null; slug: string | null; expiresAt: string;
}): Promise<void> {
  await sql`select public.rout_agent_idempotency_complete(
    ${scopeHash}, ${keyHash}, ${result.sandboxId}, ${result.workspaceId}, ${result.slug}, ${result.expiresAt}::timestamptz) as done`;
}

/** Release a claim whose operation never created anything, so a retry may proceed. */
export async function releaseIdempotency(scopeHash: string, keyHash: string): Promise<void> {
  await sql`select public.rout_agent_idempotency_release(${scopeHash}, ${keyHash}) as released`;
}

export type SandboxContext = {
  /** Raw `rsk_` key of this request: derives the draft unwrap key, never stored or logged. */
  key: string;
  keyHash: string;
  sandboxId: string;
  agentName: string;
  workspaceId: string | null;
  slug: string | null;
  expiresAt: string;
};

/**
 * Sandbox key gate: `Authorization: Bearer rsk_…`, or `Authorization: DPoP rsk_…`
 * plus a DPoP proof for keys registered with one. Returns a structured error
 * Response on failure.
 */
export async function authenticateSandbox(request: Request): Promise<SandboxContext | Response> {
  const { guardRequest } = await import("@/lib/api-guard.server");
  const limited = guardRequest(request, "agent-sandbox", 60, 60_000);
  if (limited) return agentError(429, "rate_limited", "Too many sandbox requests. Retry later.");
  const m = /^(Bearer|DPoP)\s+(\S+)$/i.exec((request.headers.get("authorization") ?? "").trim());
  const scheme = m?.[1]?.toLowerCase();
  const token = m?.[2] ?? "";
  if (!isSandboxKey(token)) return agentError(401, "invalid_token", "Send your sandbox key as `Authorization: Bearer rsk_…` (or `DPoP rsk_…` with a DPoP proof).");
  let keyHash: string;
  if (scheme === "dpop") {
    const { sandboxDpop, dpopFailure } = await import("./sandbox-dpop.server");
    const proof = await sandboxDpop(request, token);
    if (!proof.ok) return dpopFailure(proof);
    keyHash = await sha256Hex(boundKeyHashInput(token, proof.jkt));
  } else {
    // RFC 9449 §7.2: a proof next to a Bearer key is ambiguous, so it is refused rather than ignored.
    if (request.headers.get("dpop")) return agentError(400, "invalid_request", "A DPoP proof was sent with a Bearer key. Use `Authorization: DPoP rsk_…` for keys registered with DPoP.");
    keyHash = await sha256Hex(token);
  }
  const rows = (await sql`select sandbox_id, agent_name, workspace_id, slug, expires_at, claimed
      from public.rout_agent_sandbox_context(${keyHash})`) as Array<{
    sandbox_id: string; agent_name: string; workspace_id: string | null; slug: string | null; expires_at: string; claimed: boolean | null;
  }>;
  const r = rows[0];
  if (!r) return agentError(401, "invalid_token", "This sandbox key is invalid, expired, already claimed, or bound to a DPoP key you did not prove.");
  return { key: token, keyHash, sandboxId: r.sandbox_id, agentName: r.agent_name, workspaceId: r.workspace_id, slug: r.slug, expiresAt: r.expires_at };
}

export async function provisionSandboxWorkspace(ctx: SandboxContext, input: { name: string; slug: string; description?: string }) {
  const token = generateClaimToken(rnd);
  const code = generateClaimCode(rnd);
  const draft = seedWorkspaceStudio({ slug: input.slug, name: input.name, avatarUrl: null }, null);
  // Encrypted at rest until a human claims it: only the agent key, the link or the code can open it.
  const { createEnvelope, SEAL_MARKER } = await import("./agent-draft-seal");
  const sealed = { [SEAL_MARKER]: await createEnvelope(draft, { key: ctx.key, token, code: normalizeClaimCode(code)! }, ctx.sandboxId) };
  const rows = (await sql`select workspace_id, slug, expires_at from public.rout_agent_sandbox_provision(
      ${ctx.keyHash}, ${input.name}, ${input.slug}, ${input.description ?? null},
      ${await hashClaimToken(token)}, ${await sha256Hex(claimCodeHashInput(normalizeClaimCode(code)!))}, ${JSON.stringify(sealed)}::jsonb)`) as Array<{
    workspace_id: string; slug: string; expires_at: string;
  }>;
  const row = rows[0];
  if (!row) throw new Error("provision_failed");
  // The database may append a suffix to keep the slug unique: the sealed draft must carry the real one.
  if (row.slug !== input.slug) await syncDraftUsername({ ...ctx, workspaceId: row.workspace_id, slug: row.slug }, row.slug);
  return { workspaceId: row.workspace_id, slug: row.slug, expiresAt: row.expires_at, claimToken: token, claimCode: code };
}

/** Sets the locked `username` field of the sealed draft to the slug the database actually assigned. */
async function syncDraftUsername(ctx: SandboxContext, slug: string): Promise<void> {
  const state = await rawSandboxState(ctx);
  if (!state) return;
  const { openDraft, resealDraft, SEAL_MARKER } = await import("./agent-draft-seal");
  const patch = await withDataKey(ctx, state.draft, async (dk, env) => {
    if (!dk || !env) return null;
    const draft = await openDraft(env, dk);
    if (draft["username"] === slug) return null;
    return { [SEAL_MARKER]: await resealDraft(env, dk, { ...draft, username: slug }) };
  });
  if (!patch) return;
  await sql`select revision from public.rout_agent_sandbox_patch_draft(${ctx.keyHash}, ${JSON.stringify(patch)}::jsonb, ${"{}"}::jsonb)`;
}

async function rawSandboxState(ctx: SandboxContext) {
  const rows = (await sql`select draft, revision, apps from public.rout_agent_sandbox_state(${ctx.keyHash})`) as Array<{
    draft: unknown; revision: number; apps: unknown;
  }>;
  return rows[0] ?? null;
}

/** Runs `fn` with the unwrapped data key of a sealed draft; the key is wiped afterwards. */
async function withDataKey<T>(ctx: SandboxContext, draft: unknown, fn: (dk: Uint8Array | null, env: import("./agent-draft-seal").Envelope | null) => Promise<T>): Promise<T> {
  const { sealedEnvelope, unwrapDataKey } = await import("./agent-draft-seal");
  const env = sealedEnvelope(draft);
  if (!env) return fn(null, null); // provisioned before encryption at rest: stays plaintext until it expires
  const dk = await unwrapDataKey(env, "key", ctx.key);
  try {
    return await fn(dk, env);
  } finally {
    dk.fill(0);
  }
}

export async function setSandboxApps(ctx: SandboxContext, apps: SandboxAppSpec[]): Promise<number> {
  const state = await rawSandboxState(ctx);
  if (!state) throw new Error("sandbox_invalid");
  const { sealApps } = await import("./agent-draft-seal");
  const stored = await withDataKey(ctx, state.draft, async (dk, env) => (dk && env && apps.length ? sealApps(apps, dk, env.sid) : apps));
  await sql`select public.rout_agent_sandbox_set_apps(${ctx.keyHash}, ${JSON.stringify(stored)}::jsonb) as n`;
  return apps.length;
}

export async function patchSandboxProfile(ctx: SandboxContext, fields: Record<string, unknown>, prefs: Record<string, unknown>): Promise<number> {
  const state = await rawSandboxState(ctx);
  if (!state) throw new Error("sandbox_invalid");
  const { mergeDraftPatch, openDraft, resealDraft, SEAL_MARKER } = await import("./agent-draft-seal");
  const [patchFields, patchPrefs] = await withDataKey(ctx, state.draft, async (dk, env) => {
    if (!dk || !env) return [fields, prefs] as const;
    const next = mergeDraftPatch(await openDraft(env, dk), fields, prefs);
    // The db function merges shallowly, so replacing the marker key swaps the whole ciphertext.
    return [{ [SEAL_MARKER]: await resealDraft(env, dk, next) }, {}] as const;
  });
  const rows = (await sql`select revision from public.rout_agent_sandbox_patch_draft(
      ${ctx.keyHash}, ${JSON.stringify(patchFields)}::jsonb, ${JSON.stringify(patchPrefs)}::jsonb)`) as Array<{ revision: number }>;
  const row = rows[0];
  if (!row) throw new Error("sandbox_invalid");
  // A parallel patch from the same agent would have been overwritten: say so instead of hiding it.
  if (Number(row.revision) !== Number(state.revision) + 1) throw new Error("draft_conflict");
  return Number(row.revision);
}

/** Decrypted view for the agent holding the key. */
export async function readSandboxState(ctx: SandboxContext) {
  const state = await rawSandboxState(ctx);
  if (!state) return null;
  const { openApps, openDraft } = await import("./agent-draft-seal");
  return withDataKey(ctx, state.draft, async (dk, env) => ({
    draft: dk && env ? await openDraft(env, dk) : state.draft,
    revision: state.revision,
    apps: await openApps(state.apps, dk, env?.sid ?? null),
  }));
}

/**
 * Rotate the claim link + code for the sandbox key holder. The sealed draft
 * is re-wrapped under the fresh pair and the database swaps hashes and
 * envelope in one transaction (db/0314), so the old link and code die at
 * once — a lost create response or a leaked claim link is recoverable
 * without ever storing a secret. Repeatable: a lost rotation response is
 * recovered by rotating again, each time killing the previous pair.
 */
export async function rotateClaim(ctx: SandboxContext) {
  if (!ctx.workspaceId) throw new Error("sandbox_invalid");
  const state = await rawSandboxState(ctx);
  if (!state) throw new Error("sandbox_invalid");
  const token = generateClaimToken(rnd);
  const code = generateClaimCode(rnd);
  const { rewrapClaimSecrets, SEAL_MARKER } = await import("./agent-draft-seal");
  const draft = await withDataKey(ctx, state.draft, async (dk, env) =>
    dk && env
      ? { [SEAL_MARKER]: await rewrapClaimSecrets(env, dk, { token, code: normalizeClaimCode(code)! }) }
      : null,
  );
  const rows = (await sql`select workspace_id, slug, expires_at, rotations
      from public.rout_agent_sandbox_rotate_claim(
        ${ctx.keyHash}, ${await hashClaimToken(token)},
        ${await sha256Hex(claimCodeHashInput(normalizeClaimCode(code)!))},
        ${draft ? JSON.stringify(draft) : null}::jsonb)`) as Array<{
    workspace_id: string; slug: string; expires_at: string; rotations: number;
  }>;
  const row = rows[0];
  if (!row) throw new Error("sandbox_invalid");
  // Audit trail without secrets: ids and the rotation count only.
  console.info("[agent:sandbox] claim rotated", { sandbox_id: ctx.sandboxId, workspace_id: row.workspace_id, rotations: Number(row.rotations) });
  return { workspaceId: row.workspace_id, slug: row.slug, expiresAt: row.expires_at, rotations: Number(row.rotations), claimToken: token, claimCode: code };
}

/** QR code (SVG) for the claim link, drawn by ROUT itself. */
export async function claimQrSvg(url: string): Promise<string> {
  const { default: qrcode } = await import("qrcode-generator");
  const qr = qrcode(0, "M");
  qr.addData(url);
  qr.make();
  return qr.createSvgTag({ cellSize: 8, margin: 4, scalable: true });
}
