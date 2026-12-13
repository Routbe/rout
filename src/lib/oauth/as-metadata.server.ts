/**
 * Authorization-server metadata document, served identically at
 * /.well-known/openid-configuration (OIDC discovery) and
 * /.well-known/oauth-authorization-server (RFC 8414, what MCP clients
 * fetch after the RFC 9728 PRM document points them here).
 */
export async function authorizationServerMetadata(): Promise<Response> {
  const { issuer, SUPPORTED_SCOPES } = await import("./provider.server");
  const { CLAIMS_SUPPORTED } = await import("./integration-templates");
  const { nativeOidcEndpoints } = await import("./native-endpoints");
  const iss = issuer();
  const ep = nativeOidcEndpoints(iss);
  return Response.json(
    {
      issuer: iss,
      authorization_endpoint: ep.authorizationUrl,
      token_endpoint: ep.tokenUrl,
      jwks_uri: ep.jwksUrl,
      userinfo_endpoint: ep.userInfoUrl,
      response_types_supported: ["code"],
      response_modes_supported: ["query", "jwt", "query.jwt"],
      authorization_signing_alg_values_supported: ["ES256"],
      claims_parameter_supported: false,
      // RFC 9101 JAR by value for clients with registered keys. By
      // reference (request_uri fetching) is not offered; PAR has its own
      // endpoint/URN and is not JAR-by-reference.
      request_parameter_supported: true,
      request_uri_parameter_supported: false,
      request_object_signing_alg_values_supported: ["ES256", "EdDSA"],
      // Global value: standard clients may omit it. A fapi2-profile
      // client must sign (inside PAR); enforced per client, db/0328.
      require_signed_request_object: false,
      grant_types_supported: ["authorization_code", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:device_code"],
      device_authorization_endpoint: `${iss}/api/public/oauth/device_authorization`,
      subject_types_supported: ["public", "pairwise"],
      revocation_endpoint: `${iss}/api/public/oauth/revoke`,
      introspection_endpoint: `${iss}/api/public/oauth/introspect`,
      end_session_endpoint: ep.endSessionUrl,
      authorization_response_iss_parameter_supported: true,
      // RFC 9126 PAR: offered to confidential clients; not required
      // for every client (public CIMD/agent clients cannot push), so
      // the honest global value stays false. Clients with the
      // operator-assigned fapi2 profile (db/0328) must push a signed
      // JAR object here and are refused on every other carrier.
      pushed_authorization_request_endpoint: `${iss}/api/public/oauth/par`,
      require_pushed_authorization_requests: false,
      prompt_values_supported: ["none", "login", "consent"],
      acr_values_supported: ["urn:rout:acr:passkey"],
      id_token_signing_alg_values_supported: ["ES256"],
      scopes_supported: [...SUPPORTED_SCOPES],
      claims_supported: [...CLAIMS_SUPPORTED],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic", "private_key_jwt", "none"],
      token_endpoint_auth_signing_alg_values_supported: ["ES256", "EdDSA"],
      // JOSE alg names (RFC 9449): EdDSA, not the curve name Ed25519.
      dpop_signing_alg_values_supported: ["ES256", "EdDSA"],
      // 6B phase 2: CIMD primary, DCR fallback (class-1 only, rate-limited).
      registration_endpoint: `${iss}/api/public/oauth/register`,
      client_id_metadata_document_supported: true,
    },
    { headers: { "cache-control": "public, max-age=300", "access-control-allow-origin": "*" } },
  );
}
