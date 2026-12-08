/**
 * Public TypeScript interfaces for `@agentregistrar/wag`.
 */

import type { SUPPORTED_WAG_ALGS } from "./constants.js";

export type SupportedWagAlg = (typeof SUPPORTED_WAG_ALGS)[number];

/**
 * Issuer verification profile:
 * - `"wag"` (default): strict `draft-carleton-workload-authz-grant-02` requiring
 *   normalized `typ === "oauth-wag+jwt"`.
 * - `"claude_tag"`: accepts `acceptedTyps` (default `["oauth-wag+jwt", "jwt", null]`)
 *   for Claude Tag / transitional issuers.
 */
export type WagIssuerProfile = "wag" | "claude_tag";

/** Validated compact JWS protected header. */
export interface WagHeader {
  alg: SupportedWagAlg;
  typ?: string;
  kid?: string;
  [key: string]: unknown;
}

/**
 * WAG `aud` claim: either a single non-empty string (IETF WAG draft) or a
 * 1-element string tuple (Claude Managed Agents / Claude Tag).
 */
export type WagAudience = string | readonly [string];

/** Workload Authorization Grant (`oauth-wag+jwt` / `claude_tag`) claims. */
export interface WagClaims {
  iss: string;
  sub: string;
  aud: WagAudience;
  exp: number;
  iat: number;
  nbf?: number;
  jti: string;
  scope?: string;
  nickname?: string;
  tenant?: string;
  aud_tenant?: string;
  roles?: string[];
  [key: string]: unknown;
}

/** Public asymmetric JWK usable for WAG signature verification (never contains private key material). */
export interface PublicJwk extends JsonWebKey {
  kty: "EC" | "RSA" | "OKP";
  kid?: string;
  alg?: string;
  use?: "sig";
}

/** Private asymmetric JWK usable for WAG / RFC 9068 JWS signing. */
export interface PrivateJwk extends JsonWebKey {
  kty: "EC" | "RSA" | "OKP";
  kid?: string;
  alg?: SupportedWagAlg;
  use?: "sig";
}

/** Public JWKS document shape. */
export interface JwksDocument {
  keys: PublicJwk[];
}

/** Static JWKS input accepted by verifiers. */
export type JwksInput =
  | { readonly keys: readonly JsonWebKey[] }
  | readonly JsonWebKey[];

/**
 * Trusted Workload Identity Provider registration (WAG §6.1 & §6.3).
 */
export interface WagProviderRegistration {
  id?: string;
  issuer: string;
  tenantClaimName?: string;
  tenantClaimValue?: string;
  subjectPrefix?: string;
  expectedAudTenant?: string;
  jwks?: JwksInput | null;
  jwksUri?: string;
  profile?: WagIssuerProfile;
  acceptedTyps?: readonly (string | null)[];
  allowedAlgorithms?: readonly SupportedWagAlg[];
  allowUnscopedSharedIssuer?: boolean;
}

/** Verified Workload Authorization Grant assertion. */
export interface VerifiedWagAssertion {
  header: WagHeader;
  claims: WagClaims;
  issuer: string;
  subject: string;
  audience: string;
  jti: string;
  scopes: string[];
  matchedKid: string | null;
  issuedAt: number;
  expiresAt: number;
  registrationId: string;
  /** Collision-free, PostgreSQL/JSON-safe compound principal identifier (`${encodeURIComponent(registrationId)}:${encodeURIComponent(subject)}`) per WAG §4. */
  principalKey: string;
  displayNickname: string | null;
}

/** RFC 8693 / RFC 9068 `act` (actor) claim for delegated access tokens. */
export interface AccessTokenActorClaim {
  sub: string;
  iss?: string;
  [key: string]: unknown;
}

/** Standard RFC 9068 JWT OAuth 2.0 access token (`at+jwt`) claims. */
export interface AccessTokenClaims {
  iss: string;
  sub: string;
  aud: WagAudience;
  exp: number;
  iat: number;
  nbf?: number;
  jti: string;
  client_id?: string;
  scope?: string;
  scopes?: string[];
  act?: AccessTokenActorClaim;
  [key: string]: unknown;
}

/** Verified RFC 9068 JWT access token (`at+jwt`). */
export interface VerifiedAccessToken {
  header: WagHeader;
  claims: AccessTokenClaims;
  issuer: string;
  subject: string;
  audience: string;
  jti: string;
  scopes: string[];
  matchedKid: string | null;
  issuedAt: number;
  expiresAt: number;
}

/** RFC 8414 / OIDC Discovery authorization server or WAG issuer metadata. */
export interface WagIssuerMetadata {
  issuer: string;
  jwks_uri?: string;
  token_endpoint?: string;
  response_types_supported?: string[];
  grant_types_supported?: string[];
  authorization_grant_profiles_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  signing_alg_values_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
  scopes_supported?: string[];
  [key: string]: unknown;
}

/** RFC 9728 OAuth 2.0 Protected Resource Metadata document. */
export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers?: string[];
  jwks_uri?: string;
  scopes_supported?: string[];
  bearer_methods_supported?: string[];
  resource_name?: string;
  resource_documentation?: string;
  [key: string]: unknown;
}

/**
 * Pluggable single-use `jti` replay store (WAG §6.1, §9, §10).
 *
 * Implementations MUST atomically check-and-record `(issuer, jti)` so two
 * concurrent requests carrying the same `jti` cannot both succeed.
 */
export interface JtiReplayStore {
  /**
   * Attempts to consume `(issuer, jti)` until `expiresAtMs` (epoch milliseconds).
   * Returns `true` when the `jti` is fresh and now recorded, or `false` when it
   * has already been consumed (replay).
   */
  consume(
    issuer: string,
    jti: string,
    expiresAtMs: number,
  ): Promise<boolean> | boolean;
}
