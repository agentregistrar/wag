/**
 * Core pure-WebCrypto verifiers for Workload Authorization Grants
 * (`verifyWagToken`) and RFC 9068 JWT Access Tokens (`verifyAccessToken`).
 */

import {
  ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
  ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  KNOWN_SHARED_WAG_ISSUERS,
  MAX_JTI_LENGTH,
  OAUTH_JWT_ACCESS_TOKEN_TYP,
  SUPPORTED_WAG_ALGS,
  WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  WAG_DEFAULT_MAX_TTL_SECONDS,
  WAG_MAX_NICKNAME_LENGTH,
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
import {
  assertValidIssuerIdentifier,
  isRecord,
  type SafeUrlOptions,
} from "./ssrf.js";
import type {
  AccessTokenClaims,
  JtiReplayStore,
  JwksInput,
  PublicJwk,
  SupportedWagAlg,
  VerifiedAccessToken,
  VerifiedWagAssertion,
  WagAudience,
  WagClaims,
  WagIssuerProfile,
  WagProviderRegistration,
} from "./types.js";

export interface VerifyWagTokenOptions extends SafeUrlOptions {
  /** Expected `iss` claim (single issuer URL or allowlist of issuer URLs). Optional when `providers` is supplied. */
  expectedIssuer?: string | readonly string[];
  /** Multi-provider trusted Workload Identity Provider registrations (WAG §6.1 & §6.3). */
  providers?: readonly WagProviderRegistration[];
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
  /** Maximum clock skew in seconds (`0..300`, default `60`). */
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
  /** Explicitly allow unscoped assertions from a known shared multi-tenant issuer. */
  allowUnscopedSharedIssuer?: boolean;
  /** Optional scopes that MUST all be present in the token's `scope` claim. */
  requiredScopes?: readonly string[];
}

export interface VerifyAccessTokenOptions extends SafeUrlOptions {
  /** Expected `iss` claim (single issuer URL or allowlist of issuer URLs). */
  expectedIssuer: string | readonly string[];
  /** Mandatory expected `aud` (protected resource URI). */
  expectedAudience: string | readonly string[];
  /** Expected JWS `typ` header; defaults to `"at+jwt"` (RFC 9068). Pass `null` to accept untyped tokens. */
  expectedTyp?: string | null;
  /** Static authorization server public JWKS. */
  jwks?: JwksInput | null;
  /** Optional explicit authorization server JWKS URI. */
  jwksUri?: string;
  /** Optional shared {@link JwksCache} instance. */
  jwksCache?: JwksCache;
  /** Optional custom `fetch` implementation. */
  fetch?: typeof fetch;
  /** Permitted asymmetric signing algorithms. Defaults to `SUPPORTED_WAG_ALGS`. */
  allowedAlgorithms?: readonly SupportedWagAlg[];
  /** Maximum clock skew in seconds (`0..300`, default `30`). */
  clockSkewSeconds?: number;
  /** Maximum allowed token lifetime `exp - iat` in seconds (`1..86400`, default `3600`). */
  maxTtlSeconds?: number;
  /** Optional current unix timestamp (seconds) override. */
  nowSeconds?: number;
  /** Optional atomic `jti` replay store. */
  replayStore?: JtiReplayStore | null;
  /** Optional scopes that MUST all be present in the token. */
  requiredScopes?: readonly string[];
  /** Optional caller-supplied policy hook run after cryptographic & standard claim checks. */
  validateClaims?: (claims: AccessTokenClaims) => void | Promise<void>;
}

function stripTrailingSlashes(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

function resolveFiniteIntOption(
  value: number | undefined,
  defaultValue: number,
  min: number,
  max: number,
  name: string,
): number {
  if (value === undefined) return defaultValue;
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    value < min ||
    value > max
  ) {
    throw new WagVerificationError(
      "invalid_request",
      `Invalid ${name}: must be a finite number between ${min} and ${max}`,
    );
  }
  return value;
}

function resolveNowSeconds(nowSeconds: number | undefined): number {
  if (nowSeconds === undefined) {
    return Math.floor(Date.now() / 1000);
  }
  if (typeof nowSeconds !== "number" || !Number.isFinite(nowSeconds)) {
    throw new WagVerificationError(
      "invalid_request",
      "Invalid nowSeconds: must be a finite number",
    );
  }
  return nowSeconds;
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
    .filter((v): v is string => typeof v === "string")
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

function normalizeProviderRegistrations(
  options: VerifyWagTokenOptions,
): WagProviderRegistration[] {
  if (options.providers !== undefined) {
    if (!Array.isArray(options.providers) || options.providers.length === 0) {
      throw new WagVerificationError(
        "invalid_request",
        "providers must be a non-empty array when specified",
      );
    }
    for (const reg of options.providers) {
      if (typeof reg.issuer !== "string" || reg.issuer.trim().length === 0) {
        throw new WagVerificationError(
          "invalid_request",
          "Each provider registration must have a non-empty issuer string",
        );
      }
    }
    return [...options.providers];
  }

  const rawIssuers =
    options.expectedIssuer === undefined
      ? []
      : Array.isArray(options.expectedIssuer)
        ? options.expectedIssuer
        : [options.expectedIssuer];

  const issuerList = rawIssuers
    .filter((v): v is string => typeof v === "string")
    .map((v) => v.trim())
    .filter((v) => v.length > 0);

  if (issuerList.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "Either expectedIssuer or providers must be provided",
    );
  }

  return issuerList.map((issuer) => ({
    issuer,
    ...(options.tenantClaimName != null
      ? { tenantClaimName: options.tenantClaimName }
      : {}),
    ...(options.tenantClaimValue != null
      ? { tenantClaimValue: options.tenantClaimValue }
      : {}),
    ...(options.subjectPrefix != null
      ? { subjectPrefix: options.subjectPrefix }
      : {}),
    ...(options.expectedAudTenant != null
      ? { expectedAudTenant: options.expectedAudTenant }
      : {}),
    ...(options.jwks !== undefined ? { jwks: options.jwks } : {}),
    ...(options.jwksUri !== undefined ? { jwksUri: options.jwksUri } : {}),
    ...(options.profile !== undefined ? { profile: options.profile } : {}),
    ...(options.acceptedTyps !== undefined
      ? { acceptedTyps: options.acceptedTyps }
      : {}),
    ...(options.allowedAlgorithms !== undefined
      ? { allowedAlgorithms: options.allowedAlgorithms }
      : {}),
    ...(options.allowUnscopedSharedIssuer !== undefined
      ? { allowUnscopedSharedIssuer: options.allowUnscopedSharedIssuer }
      : {}),
  }));
}

function validateJwtTypForProfile(
  rawTyp: string | undefined,
  profile: WagIssuerProfile,
  acceptedTyps: readonly (string | null)[] | undefined,
): void {
  const normalizedTyp = normalizeJwtTyp(rawTyp);
  if (profile === "wag") {
    if (normalizedTyp !== WAG_TYP) {
      throw new WagVerificationError(
        "jwt_typ_invalid",
        `Expected JWT typ "${WAG_TYP}", got "${String(rawTyp ?? null)}"`,
      );
    }
    return;
  }

  const rawAccepted = acceptedTyps ?? CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS;
  const normalizedAccepted = rawAccepted.map((t) => normalizeJwtTyp(t));
  if (!normalizedAccepted.includes(normalizedTyp)) {
    throw new WagVerificationError(
      "jwt_typ_invalid",
      `JWT typ "${String(rawTyp ?? null)}" is not accepted for profile "${profile}"`,
    );
  }
}

/**
 * Verifies a Workload Authorization Grant (`oauth-wag+jwt` or `claude_tag`)
 * with full spec validation, multi-alg WebCrypto verification, RFC 7515 §4.1.9
 * `typ` normalization, multi-provider registration & tenant binding, shared-issuer
 * fail-closed checks, and optional single-use `jti` replay protection.
 */
export async function verifyWagToken(
  jwt: string,
  options: VerifyWagTokenOptions,
): Promise<VerifiedWagAssertion> {
  const nowSec = resolveNowSeconds(options.nowSeconds);
  const skewSec = resolveFiniteIntOption(
    options.clockSkewSeconds,
    WAG_DEFAULT_CLOCK_SKEW_SECONDS,
    0,
    300,
    "clockSkewSeconds",
  );
  const maxTtlSec = resolveFiniteIntOption(
    options.maxTtlSeconds,
    WAG_DEFAULT_MAX_TTL_SECONDS,
    1,
    WAG_DEFAULT_MAX_TTL_SECONDS,
    "maxTtlSeconds",
  );

  const registrations = normalizeProviderRegistrations(options);
  const allowedAlgorithms = options.allowedAlgorithms ?? SUPPORTED_WAG_ALGS;
  const decoded = decodeCompactJws(jwt, allowedAlgorithms);

  // Validate `iss` BEFORE any network JWKS fetch so untrusted issuers never trigger outbound fetches.
  const rawIss = decoded.payload.iss;
  if (typeof rawIss !== "string" || rawIss.trim().length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG iss claim must be a non-empty string",
    );
  }
  const validatedIss = assertValidIssuerIdentifier(rawIss, {
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

  // Exact Simple String Comparison per WAG §6.1 & RFC 7523 §3
  const issMatches = registrations.filter((reg) => reg.issuer === validatedIss);
  if (issMatches.length === 0) {
    throw new WagVerificationError(
      "issuer_mismatch",
      `WAG issuer "${validatedIss}" is not in trusted registrations`,
    );
  }

  for (const reg of issMatches) {
    const tName = reg.tenantClaimName?.trim() || null;
    const tVal = reg.tenantClaimValue?.trim() || null;
    if ((tName !== null && tVal === null) || (tName === null && tVal !== null)) {
      throw new WagVerificationError(
        "tenant_claim_mismatch",
        "Both tenantClaimName and tenantClaimValue must be provided together",
      );
    }
  }

  const payload = decoded.payload;
  const matchedRegs = issMatches.filter((reg) => {
    const tName = reg.tenantClaimName?.trim() || null;
    const tVal = reg.tenantClaimValue?.trim() || null;
    if (tName === null) {
      return true;
    }
    return typeof payload[tName] === "string" && payload[tName] === tVal;
  });

  if (matchedRegs.length === 0) {
    throw new WagVerificationError(
      "tenant_claim_mismatch",
      `WAG assertion did not match any registration's tenant claim for issuer "${validatedIss}"`,
    );
  }

  if (matchedRegs.length > 1) {
    throw new WagVerificationError(
      "ambiguous_provider_registration",
      "WAG assertion matched multiple Workload Identity Provider registrations (WAG §6.1)",
    );
  }

  const matchedReg = matchedRegs[0];
  const regTenantName = matchedReg.tenantClaimName?.trim() || null;
  const regTenantVal = matchedReg.tenantClaimValue?.trim() || null;
  const regSubjectPrefix =
    (matchedReg.subjectPrefix ?? options.subjectPrefix)?.trim() || null;
  const regAudTenant =
    (matchedReg.expectedAudTenant ?? options.expectedAudTenant)?.trim() || null;

  // Fail closed for known shared multi-tenant issuers unless scoped by tenant claim or subjectPrefix
  const canonicalIss = validatedIss.replace(/\/+$/, "");
  if (
    (KNOWN_SHARED_WAG_ISSUERS as readonly string[]).includes(canonicalIss) &&
    !matchedReg.allowUnscopedSharedIssuer &&
    regTenantName === null &&
    regSubjectPrefix === null
  ) {
    throw new WagVerificationError(
      "shared_issuer_unscoped",
      `Shared Workload Identity Provider "${validatedIss}" requires tenantClaimName/tenantClaimValue or subjectPrefix isolation`,
    );
  }

  if (
    matchedReg.allowedAlgorithms &&
    !matchedReg.allowedAlgorithms.includes(decoded.header.alg)
  ) {
    throw new WagVerificationError(
      "jwt_alg_rejected",
      `Algorithm "${decoded.header.alg}" is not permitted for registration "${matchedReg.issuer}"`,
    );
  }

  validateJwtTypForProfile(
    decoded.header.typ,
    matchedReg.profile ?? options.profile ?? "wag",
    matchedReg.acceptedTyps ?? options.acceptedTyps,
  );

  const { matchedKid } = await resolveKeyAndVerify(decoded, matchedReg.issuer, {
    jwks: matchedReg.jwks,
    jwksUri: matchedReg.jwksUri,
    jwksCache: options.jwksCache,
    fetch: options.fetch,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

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
  if (payload.nickname !== undefined && typeof payload.nickname !== "string") {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG nickname claim must be a string when present",
    );
  }
  if (payload.tenant !== undefined && typeof payload.tenant !== "string") {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG tenant claim must be a string when present",
    );
  }
  if (
    payload.aud_tenant !== undefined &&
    typeof payload.aud_tenant !== "string"
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG aud_tenant claim must be a string when present",
    );
  }
  if (
    payload.roles !== undefined &&
    (!Array.isArray(payload.roles) ||
      !payload.roles.every((r) => typeof r === "string"))
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG roles claim must be an array of strings when present",
    );
  }

  if (regSubjectPrefix !== null && !sub.startsWith(regSubjectPrefix)) {
    throw new WagVerificationError(
      "subject_prefix_mismatch",
      "WAG subject does not match required subjectPrefix",
    );
  }

  if (regAudTenant !== null && payload.aud_tenant !== regAudTenant) {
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

  const registrationId =
    matchedReg.id?.trim() ||
    (regTenantName !== null
      ? `${matchedReg.issuer}#${regTenantName}=${regTenantVal ?? ""}`
      : matchedReg.issuer);
  const principalKey = `${encodeURIComponent(registrationId)}:${encodeURIComponent(sub)}`;

  let displayNickname: string | null = null;
  if (typeof payload.nickname === "string") {
    const cleaned = payload.nickname
      .replace(/[\u0000-\u001f\u007f]/g, "")
      .trim();
    if (cleaned.length > 0) {
      displayNickname = Array.from(cleaned)
        .slice(0, WAG_MAX_NICKNAME_LENGTH)
        .join("");
    }
  }

  // Single-use jti replay check AFTER cryptographic and claim verification
  if (options.replayStore) {
    const fresh = await options.replayStore.consume(
      registrationId,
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
    issuer: validatedIss,
    subject: sub,
    audience: actualAud,
    jti,
    scopes,
    matchedKid,
    issuedAt: iat,
    expiresAt: exp,
    registrationId,
    principalKey,
    displayNickname,
  };
}

/**
 * Verifies a standard RFC 9068 JWT OAuth 2.0 Access Token (`typ: "at+jwt"`)
 * against the issuing Authorization Server's public JWKS.
 */
export async function verifyAccessToken(
  jwt: string,
  options: VerifyAccessTokenOptions,
): Promise<VerifiedAccessToken> {
  const nowSec = resolveNowSeconds(options.nowSeconds);
  const skewSec = resolveFiniteIntOption(
    options.clockSkewSeconds,
    ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
    0,
    300,
    "clockSkewSeconds",
  );
  const maxTtlSec = resolveFiniteIntOption(
    options.maxTtlSeconds,
    ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
    1,
    86400,
    "maxTtlSeconds",
  );

  const rawIssuers = Array.isArray(options.expectedIssuer)
    ? options.expectedIssuer
    : options.expectedIssuer !== undefined
      ? [options.expectedIssuer]
      : [];
  const expectedIssuers = rawIssuers
    .filter((v): v is string => typeof v === "string")
    .map(stripTrailingSlashes)
    .filter(Boolean);
  if (expectedIssuers.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "expectedIssuer is required for verifyAccessToken",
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
      "expectedAudience is mandatory for verifyAccessToken",
    );
  }

  const allowedAlgorithms = options.allowedAlgorithms ?? SUPPORTED_WAG_ALGS;
  const decoded = decodeCompactJws(jwt, allowedAlgorithms);

  const expectedTyp =
    options.expectedTyp === undefined
      ? OAUTH_JWT_ACCESS_TOKEN_TYP
      : options.expectedTyp;
  if (
    normalizeJwtTyp(decoded.header.typ) !== normalizeJwtTyp(expectedTyp)
  ) {
    throw new WagVerificationError(
      "jwt_typ_invalid",
      `Expected JWT typ "${String(expectedTyp)}", got "${String(decoded.header.typ ?? null)}"`,
    );
  }

  const rawIss = decoded.payload.iss;
  if (
    typeof rawIss !== "string" ||
    rawIss.trim().length === 0 ||
    !expectedIssuers.includes(stripTrailingSlashes(rawIss))
  ) {
    throw new WagVerificationError(
      "issuer_mismatch",
      `Access token issuer "${String(rawIss)}" is not in expectedIssuer`,
    );
  }
  const matchedIssuer = stripTrailingSlashes(rawIss);

  const { matchedKid } = await resolveKeyAndVerify(decoded, matchedIssuer, {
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
      "Access token sub claim must be a non-empty string",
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
      `Access token jti claim must be a non-empty string up to ${MAX_JTI_LENGTH} characters`,
    );
  }

  const { normalized: actualAud } = parseAudienceClaim(payload.aud);
  if (!matchesExpectedAudience(actualAud, expectedAudList)) {
    throw new WagVerificationError(
      "audience_mismatch",
      `Access token audience "${actualAud}" is not permitted`,
    );
  }

  const { iat, exp } = validateNumericTimeClaims(
    payload,
    nowSec,
    skewSec,
    maxTtlSec,
    "Access token",
  );

  if (payload.scope !== undefined && typeof payload.scope !== "string") {
    throw new WagVerificationError(
      "claims_invalid",
      "Access token scope claim must be a string when present",
    );
  }
  if (
    payload.scopes !== undefined &&
    (!Array.isArray(payload.scopes) ||
      !payload.scopes.every((s) => typeof s === "string"))
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      "Access token scopes claim must be an array of strings when present",
    );
  }
  if (payload.client_id !== undefined && typeof payload.client_id !== "string") {
    throw new WagVerificationError(
      "claims_invalid",
      "Access token client_id claim must be a string when present",
    );
  }
  if (payload.act !== undefined) {
    if (
      !isRecord(payload.act) ||
      typeof payload.act.sub !== "string" ||
      payload.act.sub.length === 0 ||
      (payload.act.iss !== undefined && typeof payload.act.iss !== "string")
    ) {
      throw new WagVerificationError(
        "claims_invalid",
        "Access token act claim must be an object with a non-empty sub string",
      );
    }
  }

  const scopes = normalizeScopeList(
    Array.isArray(payload.scopes) ? payload.scopes : undefined,
    payload.scope,
  );

  if (options.requiredScopes && options.requiredScopes.length > 0) {
    const missing = options.requiredScopes.filter((s) => !scopes.includes(s));
    if (missing.length > 0) {
      throw new WagVerificationError(
        "insufficient_scope",
        `Access token is missing required scope(s): ${missing.join(", ")}`,
      );
    }
  }

  if (options.validateClaims) {
    await options.validateClaims(payload as AccessTokenClaims);
  }

  if (options.replayStore) {
    const fresh = await options.replayStore.consume(
      matchedIssuer,
      jti,
      (exp + skewSec) * 1000,
    );
    if (!fresh) {
      throw new WagVerificationError(
        "jti_replayed",
        `Access token jti "${jti}" has already been consumed`,
      );
    }
  }

  return {
    header: decoded.header,
    claims: payload as AccessTokenClaims,
    issuer: matchedIssuer,
    subject: sub,
    audience: actualAud,
    jti,
    scopes,
    matchedKid,
    issuedAt: iat,
    expiresAt: exp,
  };
}
