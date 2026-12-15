export function hybridReadyJwks<T extends { keys: unknown[] }>(jwks: T) {
  return {
    ...jwks,
    rout_pq_readiness: {
      version: 1,
      status: "metadata-only",
      candidate: "ML-DSA-65",
      // Hybrid profile engine exists (src/lib/crypto/hybrid-jws.ts,
      // Ed25519+ML-DSA-65 general JWS, both signatures required) but no
      // hybrid token is issued and no PQ key is published yet.
      hybrid_profile: "Ed25519+ML-DSA-65",
      hybrid_signing_enabled: false,
      post_quantum_keys_published: false,
    },
  };
}
