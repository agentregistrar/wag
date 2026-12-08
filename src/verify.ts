/**
 * Core pure-WebCrypto verifiers for Workload Authorization Grants
 * (`verifyWagToken`) and Agent Registrar gateway access tokens
 * (`verifyGatewayAccessToken`).
 */

import {
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  GW_ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
  GW_ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  GW_ACCESS_TOKEN_TYP,
  MAX_JTI_LENGTH,
  SUPPORTED_WAG_ALGS,
  WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  WAG_DEFAULT_MAX_TTL_SECONDS,
  WAG_TYP,
} from "./constants.js";
import { JwksCache } from "./discovery.js";
import { WagVerificationError } from "./errors.js";
import {
  decodeCompactJws,
  extractPublicJwks,
  isJwkCompatibleWithAlg,
  normalizeJwtTyp,
  verifyJwsSignature,
  type DecodedCompactJws,
} from "./jws.js";
import type { SafeUrlOptions } from "./ssrf.js";
import type {
  GatewayAccessTokenClaims,
  JtiReplayStore,
  JwksInput,
  PublicJwk,
  SupportedWagAlg,
  VerifiedGatewayAccessToken,
  VerifiedWagAssertion,
  WagAudience,
  WagClaims,
  WagIssuerProfile,
} from "./types.js";

export interface VerifyWagTokenOptions extends SafeUrlOptions {
  /** Expected `iss` claim (single issuer URL or allowlist of issuer URLs). */
  expectedIssuer: string | readonly string[];
  /** Allowed `aud` claim value(s); matches a single string or 1-element array. */
  expectedAudience: string | readonly string[];
  /** Static JWKS tried before any network fetch. */
  jwks?: JwksInput | null;
  /** Optional explicit JWKS URI (bypasses RFC 8414 / OIDC discovery). */
  jwksUri?: string;
  /** Optional shared {@link JwksCache} instance for caching, cooldown, and coalescing. */
  jwksCache?: JwksCache;
  /** Optional custom `fetch` implementation used when `jwksCache` is not provided. */
  fetch?: typeof fetch;
  /** Verification profile (`"wag"` default or `"claude_tag"`). */
  profile?: WagIssuerProfile;
  /** Accepted `typ` values for `profile: "claude_tag"`. Normalized per RFC 7515 §4.1.9. */
  acceptedTyps?: readonly (string | null)[];
  /** Permitted asymmetric signing algorithms. Defaults to `SUPPORTED_WAG_ALGS`. */
  allowedAlgorithms?: readonly SupportedWagAlg[];
  /** Maximum clock skew in seconds (`0..60`, default `60`). */
  clockSkewSeconds?: number;
  /** Maximum allowed assertion lifetime `exp - iat` in seconds (`1..900`, default `900`). */
  maxTtlSeconds?: number;
  /** Optional current unix timestamp (seconds) override for deterministic testing. */
  nowSeconds?: number;
  /** Optional atomic `jti` replay store (WAG §6.1). */
  replayStore?: JtiReplayStore | null;
  /** Optional required tenant claim name (must be paired with `tenantClaimValue`). */
  tenantClaimName?: string | null;
  /** Optional required exact string value of `tenantClaimName`. */
  tenantClaimValue?: string | null;
  /** Optional required prefix for `sub`. */
  subjectPrefix?: string | null;
  /** Optional required exact value for `aud_tenant`. */
  expectedAudTenant?: string | null;
  /** Optional scopes that MUST all be present in the token's `scope` claim. */
  requiredScopes?: readonly string[];
}

export interface VerifyGatewayAccessTokenOptions extends SafeUrlOptions {
  /** Expected `iss` claim (e.g. `https://agentregistrar.dev`). */
  expectedIssuer: string;
  /** Mandatory expected `aud` (gateway `resource_uri`). */
  expectedAudience: string | readonly string[];
  /** Mandatory expected owning organization ID (`org_id`). */
  expectedOrgId: string;
  /** Static broker public JWKS. */
  jwks?: JwksInput | null;
  /** Optional explicit broker JWKS URI. */
  jwksUri?: string;
  /** Optional shared {@link JwksCache} instance. */
  jwksCache?: JwksCache;
  /** Optional custom `fetch` implementation. */
  fetch?: typeof fetch;
  /** Permitted asymmetric signing algorithms. Defaults to `SUPPORTED_WAG_ALGS`. */
  allowedAlgorithms?: readonly SupportedWagAlg[];
  /** Maximum clock skew in seconds (`0..60`, default `30`). */
  clockSkewSeconds?: number;
  /** Maximum allowed token lifetime `exp - iat` in seconds (`1..3600`, default `3600`). */
  maxTtlSeconds?: number;
  /** Optional current unix timestamp (seconds) override. */
  nowSeconds?: number;
  /** Optional atomic `jti` replay store. */
  replayStore?: JtiReplayStore | null;
  /** Optional scopes that MUST all be present in the token. */
  requiredScopes?: readonly string[];
}

function stripTrailingSlashes(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

function parseAudienceClaim(rawAud: unknown): {
  claimValue: WagAudience;
  normalized: string;
} {
  if (typeof rawAud === "string" && rawAud.length > 0) {
    return { claimValue: rawAud, normalized: rawAud };
  }
  if (
    Array.isArray(rawAud) &&
    rawAud.length === 1 &&
    typeof rawAud[0] === "string" &&
    rawAud[0].length > 0
  ) {
    return {
      claimValue: [rawAud[0]] as readonly [string],
      normalized: rawAud[0],
    };
  }
  throw new WagVerificationError(
    "claims_invalid",
    "Token aud must be a non-empty string or a 1-element string array",
  );
}

function matchesExpectedAudience(
  actualAud: string,
  expectedAudience: string | readonly string[],
): boolean {
  const allowedList = (
    Array.isArray(expectedAudience) ? expectedAudience : [expectedAudience]
  )
    .map(stripTrailingSlashes)
    .filter((v) => v.length > 0);
  if (allowedList.length === 0) return false;
  const normalizedActual = stripTrailingSlashes(actualAud);
  return (
    allowedList.includes(actualAud) || allowedList.includes(normalizedActual)
  );
}

function normalizeScopeList(
  scopes?: readonly unknown[],
  scopeString?: unknown,
): string[] {
  const out = new Set<string>();
  if (Array.isArray(scopes)) {
    for (const entry of scopes) {
      if (typeof entry === "string") {
        const trimmed = entry.trim();
        if (trimmed.length > 0) out.add(trimmed);
      }
    }
  }
  if (typeof scopeString === "string") {
    for (const part of scopeString.split(/\s+/)) {
      const trimmed = part.trim();
      if (trimmed.length > 0) out.add(trimmed);
    }
  }
  return [...out];
}

function findMatchingKey(
  keys: readonly PublicJwk[],
  kid: string | null,
  alg: SupportedWagAlg,
): PublicJwk | null {
  const compatible = keys.filter((k) => isJwkCompatibleWithAlg(k, alg));
  if (kid !== null) {
    return compatible.find((k) => k.kid === kid) ?? null;
  }
  if (compatible.length === 1) {
    return compatible[0];
  }
  return null;
}

async function resolveKeyAndVerify(
  decoded: DecodedCompactJws,
  matchedIssuer: string,
  options: {
    jwks?: JwksInput | null;
    jwksUri?: string;
    jwksCache?: JwksCache;
    fetch?: typeof fetch;
    allowInsecureLocalhost?: boolean;
  },
): Promise<{ matchedKid: string | null }> {
  const kid =
    typeof decoded.header.kid === "string" && decoded.header.kid.length > 0
      ? decoded.header.kid
      : null;
  const alg = decoded.header.alg;

  const cache =
    options.jwksCache ??
    (options.jwksUri || !options.jwks
      ? new JwksCache({
          fetch: options.fetch,
          allowInsecureLocalhost: options.allowInsecureLocalhost,
        })
      : null);

  let candidateKey: PublicJwk | null = null;

  if (options.jwks) {
    const staticKeys = extractPublicJwks(options.jwks);
    candidateKey = findMatchingKey(staticKeys, kid, alg);
  }

  if (candidateKey === null && cache !== null) {
    if (options.jwksUri) {
      const keys = await cache.getKeys(options.jwksUri);
      candidateKey = findMatchingKey(keys, kid, alg);
      if (candidateKey === null) {
        const refreshed = await cache.getKeys(options.jwksUri, {
          forceRefresh: true,
        });
        candidateKey = findMatchingKey(refreshed, kid, alg);
      }
    } else if (!options.jwks) {
      const keys = await cache.getKeysForIssuer(matchedIssuer);
      candidateKey = findMatchingKey(keys, kid, alg);
      if (candidateKey === null) {
        const refreshed = await cache.getKeysForIssuer(matchedIssuer, {
          forceRefresh: true,
        });
        candidateKey = findMatchingKey(refreshed, kid, alg);
      }
    }
  }

  if (candidateKey === null) {
    throw new WagVerificationError(
      "jwks_no_matching_key",
      kid
        ? `No matching ${alg} public key found for kid "${kid}"`
        : `No unambiguous ${alg} public key found in JWKS`,
    );
  }

  const valid = await verifyJwsSignature(decoded, candidateKey);
  if (!valid) {
    throw new WagVerificationError(
      "signature_invalid",
      "JWT cryptographic signature verification failed",
    );
  }

  return { matchedKid: candidateKey.kid ?? kid };
}

function validateNumericTimeClaims(
  payload: Record<string, unknown>,
  nowSec: number,
  skewSec: number,
  maxTtlSec: number,
  label: string,
): { iat: number; exp: number; nbf?: number } {
  const iat = payload.iat;
  const exp = payload.exp;
  const nbf = payload.nbf;

  if (
    typeof iat !== "number" ||
    !Number.isInteger(iat) ||
    typeof exp !== "number" ||
    !Number.isInteger(exp)
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `${label} must carry integer iat and exp claims`,
    );
  }
  if (nbf !== undefined && (typeof nbf !== "number" || !Number.isInteger(nbf))) {
    throw new WagVerificationError(
      "claims_invalid",
      `${label} nbf claim must be an integer when present`,
    );
  }

  if (exp <= iat) {
    throw new WagVerificationError(
      "token_ttl_exceeded",
      `${label} exp must be strictly greater than iat`,
    );
  }
  if (exp - iat > maxTtlSec) {
    throw new WagVerificationError(
      "token_ttl_exceeded",
      `${label} lifetime (${exp - iat}s) exceeds maximum allowed (${maxTtlSec}s)`,
    );
  }
  if (iat > nowSec + skewSec) {
    throw new WagVerificationError(
      "token_not_yet_valid",
      `${label} iat is too far in the future`,
    );
  }
  if (exp + skewSec <= nowSec) {
    throw new WagVerificationError("token_expired", `${label} has expired`);
  }
  if (nbf !== undefined && nbf - skewSec > nowSec) {
    throw new WagVerificationError(
      "token_not_yet_valid",
      `${label} is not yet valid (nbf)`,
    );
  }

  return { iat, exp, ...(nbf !== undefined ? { nbf } : {}) };
}

/**
 * Verifies a Workload Authorization Grant (`oauth-wag+jwt` or `claude_tag`)
 * with full spec validation, multi-alg WebCrypto verification, RFC 7515 §4.1.9
 * `typ` normalization, tenant binding, and optional single-use `jti` replay
 * protection.
 */
export async function verifyWagToken(
  jwt: string,
  options: VerifyWagTokenOptions,
): Promise<VerifiedWagAssertion> {
  const allowedAlgorithms = options.allowedAlgorithms ?? SUPPORTED_WAG_ALGS;
  const decoded = decodeCompactJws(jwt, allowedAlgorithms);

  // Validate `typ` per RFC 7515 §4.1.9 (case-insensitive, optional `application/` prefix)
  const profile: WagIssuerProfile = options.profile ?? "wag";
  const normalizedTyp = normalizeJwtTyp(decoded.header.typ);

  if (profile === "wag") {
    if (normalizedTyp !== WAG_TYP) {
      throw new WagVerificationError(
        "jwt_typ_invalid",
        `Expected JWT typ "${WAG_TYP}", got "${String(decoded.header.typ ?? null)}"`,
      );
    }
  } else {
    const rawAccepted = options.acceptedTyps ?? CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS;
    const normalizedAccepted = rawAccepted.map((t) => normalizeJwtTyp(t));
    if (!normalizedAccepted.includes(normalizedTyp)) {
      throw new WagVerificationError(
        "jwt_typ_invalid",
        `JWT typ "${String(decoded.header.typ ?? null)}" is not accepted for profile "${profile}"`,
      );
    }
  }

  // Validate `iss` BEFORE any network JWKS fetch so untrusted issuers never trigger outbound fetches.
  const rawIss = decoded.payload.iss;
  if (typeof rawIss !== "string" || rawIss.trim().length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG iss claim must be a non-empty string",
    );
  }
  const normalizedTokenIss = stripTrailingSlashes(rawIss);
  const expectedIssuers = (
    Array.isArray(options.expectedIssuer)
      ? options.expectedIssuer
      : [options.expectedIssuer]
  )
    .map(stripTrailingSlashes)
    .filter((v) => v.length > 0);

  if (!expectedIssuers.includes(normalizedTokenIss)) {
    throw new WagVerificationError(
      "issuer_mismatch",
      `WAG issuer "${rawIss}" is not in expectedIssuer`,
    );
  }

  const { matchedKid } = await resolveKeyAndVerify(decoded, normalizedTokenIss, {
    jwks: options.jwks,
    jwksUri: options.jwksUri,
    jwksCache: options.jwksCache,
    fetch: options.fetch,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

  const payload = decoded.payload;

  const sub = payload.sub;
  if (typeof sub !== "string" || sub.length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG sub claim must be a non-empty string",
    );
  }

  const jti = payload.jti;
  if (
    typeof jti !== "string" ||
    jti.length === 0 ||
    jti.length > MAX_JTI_LENGTH
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `WAG jti claim must be a non-empty string up to ${MAX_JTI_LENGTH} characters`,
    );
  }

  const { normalized: actualAud } = parseAudienceClaim(payload.aud);
  if (!matchesExpectedAudience(actualAud, options.expectedAudience)) {
    throw new WagVerificationError(
      "audience_mismatch",
      `WAG audience "${actualAud}" is not permitted`,
    );
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skewSec = Math.min(
    Math.max(0, options.clockSkewSeconds ?? WAG_DEFAULT_CLOCK_SKEW_SECONDS),
    WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  );
  const maxTtlSec = Math.min(
    Math.max(1, options.maxTtlSeconds ?? WAG_DEFAULT_MAX_TTL_SECONDS),
    WAG_DEFAULT_MAX_TTL_SECONDS,
  );

  const { iat, exp } = validateNumericTimeClaims(
    payload,
    nowSec,
    skewSec,
    maxTtlSec,
    "WAG assertion",
  );

  if (payload.scope !== undefined && typeof payload.scope !== "string") {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG scope claim must be a string when present",
    );
  }

  // Tenant isolation bindings
  const tenantClaimName = options.tenantClaimName?.trim() || null;
  const tenantClaimValue = options.tenantClaimValue?.trim() || null;
  if (tenantClaimName !== null || tenantClaimValue !== null) {
    if (tenantClaimName === null || tenantClaimValue === null) {
      throw new WagVerificationError(
        "tenant_claim_mismatch",
        "Both tenantClaimName and tenantClaimValue must be provided together",
      );
    }
    const rawTenantVal = payload[tenantClaimName];
    if (typeof rawTenantVal !== "string" || rawTenantVal !== tenantClaimValue) {
      throw new WagVerificationError(
        "tenant_claim_mismatch",
        `WAG claim "${tenantClaimName}" did not match expected tenant value`,
      );
    }
  }

  const subjectPrefix = options.subjectPrefix?.trim() || null;
  if (subjectPrefix !== null && !sub.startsWith(subjectPrefix)) {
    throw new WagVerificationError(
      "subject_prefix_mismatch",
      "WAG subject does not match required subjectPrefix",
    );
  }

  const expectedAudTenant = options.expectedAudTenant?.trim() || null;
  if (expectedAudTenant !== null && payload.aud_tenant !== expectedAudTenant) {
    throw new WagVerificationError(
      "aud_tenant_mismatch",
      "WAG aud_tenant claim is missing or does not match expectedAudTenant",
    );
  }

  const scopes = normalizeScopeList(undefined, payload.scope);
  if (options.requiredScopes && options.requiredScopes.length > 0) {
    const missing = options.requiredScopes.filter((s) => !scopes.includes(s));
    if (missing.length > 0) {
      throw new WagVerificationError(
        "invalid_scope",
        `WAG assertion is missing required scope(s): ${missing.join(", ")}`,
      );
    }
  }

  // Single-use jti replay check AFTER cryptographic and claim verification
  if (options.replayStore) {
    const fresh = await options.replayStore.consume(
      normalizedTokenIss,
      jti,
      (exp + skewSec) * 1000,
    );
    if (!fresh) {
      throw new WagVerificationError(
        "jti_replayed",
        `WAG assertion jti "${jti}" has already been consumed`,
      );
    }
  }

  return {
    header: decoded.header,
    claims: payload as WagClaims,
    issuer: normalizedTokenIss,
    subject: sub,
    audience: actualAud,
    jti,
    scopes,
    matchedKid,
    issuedAt: iat,
    expiresAt: exp,
  };
}

/**
 * Verifies an Agent Registrar gateway access token (`typ: "ar-gw-access+jwt"`)
 * offline against the broker's public JWKS.
 *
 * Strictly requires BOTH `expectedAudience` and `expectedOrgId`, and validates
 * `iat`, `exp`, `nbf`, and `maxTtlSeconds` to prevent audience-skipping or
 * overly long-lived token acceptance.
 */
export async function verifyGatewayAccessToken(
  jwt: string,
  options: VerifyGatewayAccessTokenOptions,
): Promise<VerifiedGatewayAccessToken> {
  // Runtime fail-closed checks for mandatory binding options
  const expectedIssuer = stripTrailingSlashes(options.expectedIssuer ?? "");
  if (expectedIssuer.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "expectedIssuer is required for verifyGatewayAccessToken",
    );
  }
  const rawAud = options.expectedAudience;
  const expectedAudList = Array.isArray(rawAud)
    ? rawAud
        .filter((v): v is string => typeof v === "string")
        .map(stripTrailingSlashes)
        .filter(Boolean)
    : typeof rawAud === "string"
      ? [stripTrailingSlashes(rawAud)].filter(Boolean)
      : [];
  if (expectedAudList.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "expectedAudience is mandatory for verifyGatewayAccessToken",
    );
  }
  const expectedOrgId = (options.expectedOrgId ?? "").trim();
  if (expectedOrgId.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "expectedOrgId is mandatory for verifyGatewayAccessToken",
    );
  }

  const allowedAlgorithms = options.allowedAlgorithms ?? SUPPORTED_WAG_ALGS;
  const decoded = decodeCompactJws(jwt, allowedAlgorithms);

  if (normalizeJwtTyp(decoded.header.typ) !== GW_ACCESS_TOKEN_TYP) {
    throw new WagVerificationError(
      "jwt_typ_invalid",
      `Expected JWT typ "${GW_ACCESS_TOKEN_TYP}", got "${String(decoded.header.typ ?? null)}"`,
    );
  }

  const rawIss = decoded.payload.iss;
  if (typeof rawIss !== "string" || stripTrailingSlashes(rawIss) !== expectedIssuer) {
    throw new WagVerificationError(
      "issuer_mismatch",
      `Gateway access token issuer "${String(rawIss)}" does not match expected issuer "${expectedIssuer}"`,
    );
  }

  const { matchedKid } = await resolveKeyAndVerify(decoded, expectedIssuer, {
    jwks: options.jwks,
    jwksUri: options.jwksUri,
    jwksCache: options.jwksCache,
    fetch: options.fetch,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

  const payload = decoded.payload;

  const sub = payload.sub;
  if (typeof sub !== "string" || sub.length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "Gateway access token sub claim must be a non-empty string",
    );
  }

  const jti = payload.jti;
  if (
    typeof jti !== "string" ||
    jti.length === 0 ||
    jti.length > MAX_JTI_LENGTH
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `Gateway access token jti claim must be a non-empty string up to ${MAX_JTI_LENGTH} characters`,
    );
  }

  const orgId = payload.org_id;
  if (typeof orgId !== "string" || orgId.length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "Gateway access token org_id claim must be a non-empty string",
    );
  }
  if (orgId !== expectedOrgId) {
    throw new WagVerificationError(
      "org_mismatch",
      "Gateway access token org_id does not match expectedOrgId",
    );
  }

  const stewardSub = payload.steward_sub;
  if (typeof stewardSub !== "string" || stewardSub.length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "Gateway access token steward_sub claim must be a non-empty string",
    );
  }

  const teamId =
    payload.team_id === undefined || payload.team_id === null
      ? null
      : typeof payload.team_id === "string" && payload.team_id.length > 0
        ? payload.team_id
        : (() => {
            throw new WagVerificationError(
              "claims_invalid",
              "Gateway access token team_id must be a non-empty string or null",
            );
          })();

  const { normalized: actualAud } = parseAudienceClaim(payload.aud);
  if (!matchesExpectedAudience(actualAud, expectedAudList)) {
    throw new WagVerificationError(
      "audience_mismatch",
      `Gateway access token audience "${actualAud}" is not permitted`,
    );
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skewSec = Math.min(
    Math.max(
      0,
      options.clockSkewSeconds ?? GW_ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
    ),
    WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  );
  const maxTtlSec = Math.min(
    Math.max(
      1,
      options.maxTtlSeconds ?? GW_ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
    ),
    GW_ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  );

  const { iat, exp } = validateNumericTimeClaims(
    payload,
    nowSec,
    skewSec,
    maxTtlSec,
    "Gateway access token",
  );

  const scopes = normalizeScopeList(
    Array.isArray(payload.scopes) ? payload.scopes : undefined,
    payload.scope,
  );

  if (options.requiredScopes && options.requiredScopes.length > 0) {
    const missing = options.requiredScopes.filter((s) => !scopes.includes(s));
    if (missing.length > 0) {
      throw new WagVerificationError(
        "invalid_scope",
        `Gateway access token is missing required scope(s): ${missing.join(", ")}`,
      );
    }
  }

  if (options.replayStore) {
    const fresh = await options.replayStore.consume(
      expectedIssuer,
      jti,
      (exp + skewSec) * 1000,
    );
    if (!fresh) {
      throw new WagVerificationError(
        "jti_replayed",
        `Gateway access token jti "${jti}" has already been consumed`,
      );
    }
  }

  return {
    header: decoded.header,
    claims: payload as GatewayAccessTokenClaims,
    issuer: expectedIssuer,
    subject: sub,
    audience: actualAud,
    orgId,
    teamId,
    stewardSub,
    jti,
    scopes,
    matchedKid,
    issuedAt: iat,
    expiresAt: exp,
  };
}
