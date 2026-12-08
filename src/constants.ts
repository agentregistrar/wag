/**
 * Standard Workload Authorization Grant (WAG) URNs, headers, algorithms, and
 * security defaults (`draft-carleton-workload-authz-grant-02`, MCP `ext-auth`,
 * RFC 7523, RFC 8693, RFC 8414, RFC 9728).
 */

/** RFC 7523 JWT Bearer grant type URN. */
export const WAG_GRANT_TYPE_JWT_BEARER =
  "urn:ietf:params:oauth:grant-type:jwt-bearer" as const;

/** Alias for {@link WAG_GRANT_TYPE_JWT_BEARER}. */
export const JWT_BEARER_GRANT_TYPE = WAG_GRANT_TYPE_JWT_BEARER;

/** RFC 8693 OAuth 2.0 Token Exchange grant type URN. */
export const WAG_GRANT_TYPE_TOKEN_EXCHANGE =
  "urn:ietf:params:oauth:grant-type:token-exchange" as const;

/** Alias for {@link WAG_GRANT_TYPE_TOKEN_EXCHANGE}. */
export const TOKEN_EXCHANGE_GRANT_TYPE = WAG_GRANT_TYPE_TOKEN_EXCHANGE;

/** RFC 8414 `authorization_grant_profiles_supported` URN for WAG. */
export const WAG_GRANT_PROFILE =
  "urn:ietf:params:oauth:grant-profile:wag" as const;

/** RFC 8693 token type URN for Workload Authorization Grants. */
export const WAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag" as const;

/** RFC 8693 token type URN for standard OAuth 2.0 access tokens. */
export const OAUTH_ACCESS_TOKEN_TYPE =
  "urn:ietf:params:oauth:token-type:access_token" as const;

/** JWS `typ` media subtype for standard Workload Authorization Grants. */
export const WAG_TYP = "oauth-wag+jwt" as const;

/** JWS `typ` media subtype for standard RFC 9068 JWT OAuth 2.0 access tokens. */
export const OAUTH_JWT_ACCESS_TOKEN_TYP = "at+jwt" as const;

/** Asymmetric JWS algorithms supported by this verifier (`none` and `HS*` are strictly forbidden). */
export const SUPPORTED_WAG_ALGS = [
  "ES256",
  "ES384",
  "RS256",
  "PS256",
  "EdDSA",
] as const;

/** JWS header parameters strictly forbidden to prevent key-injection / SSRF attacks (RFC 8725). */
export const FORBIDDEN_HEADER_PARAMS = ["jwk", "jku", "x5u", "x5c"] as const;

/** Default maximum allowed WAG lifetime (`exp - iat`) in seconds (15 minutes). */
export const WAG_DEFAULT_MAX_TTL_SECONDS = 900;

/** Default maximum allowed clock skew in seconds for WAG verification. */
export const WAG_DEFAULT_CLOCK_SKEW_SECONDS = 60;

/** Default maximum allowed access token lifetime (`exp - iat`) in seconds (1 hour). */
export const ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS = 3600;

/** Default maximum allowed clock skew in seconds for access token verification. */
export const ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS = 30;

/** Maximum allowed `nickname` length in Unicode code points (WAG). */
export const WAG_MAX_NICKNAME_LENGTH = 64;

/** Maximum allowed `POST /token` form body size in bytes (64 KiB). */
export const DEFAULT_MAX_TOKEN_REQUEST_BYTES = 64 * 1024;

/** Maximum allowed `jti` claim length in characters. */
export const MAX_JTI_LENGTH = 512;

/** Default accepted normalized JWS `typ` values for `profile: "claude_tag"`. */
export const CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS: readonly (string | null)[] = [
  WAG_TYP,
  "jwt",
  null,
] as const;

/**
 * Known multi-tenant shared Workload Identity Providers where `iss` alone does
 * not uniquely identify a single tenant.
 */
export const KNOWN_SHARED_WAG_ISSUERS = [
  "https://identity.anthropic.com/agents",
] as const;

/** Maximum allowed response body size in bytes for discovery and JWKS fetches (256 KiB). */
export const DEFAULT_MAX_RESPONSE_BYTES = 256 * 1024;

/** Default fetch timeout in milliseconds for discovery, JWKS, and token exchange calls. */
export const DEFAULT_FETCH_TIMEOUT_MS = 5_000;

/** Default JWKS cache TTL in milliseconds (5 minutes). */
export const DEFAULT_JWKS_TTL_MS = 300_000;

/** Default minimum interval between forced `kid`-miss JWKS refreshes in milliseconds (30 seconds). */
export const DEFAULT_JWKS_KID_MISS_COOLDOWN_MS = 30_000;
