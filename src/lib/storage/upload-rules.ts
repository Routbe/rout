/** Direct workspace capabilities expire quickly after membership was checked. */
export const WORKSPACE_UPLOAD_URL_TTL_SECONDS = 30;
export const PERSONAL_UPLOAD_URL_TTL_SECONDS = 300;

export function uploadUrlTtlSeconds(scope: "user" | "workspace"): number {
  return scope === "workspace" ? WORKSPACE_UPLOAD_URL_TTL_SECONDS : PERSONAL_UPLOAD_URL_TTL_SECONDS;
}
