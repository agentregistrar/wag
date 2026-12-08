/**
 * Pure-WebCrypto key generation, public JWK export, and compact JWS signing
 * for Workload Authorization Grants (`oauth-wag+jwt`) and RFC 9068 access
 * tokens (`at+jwt`). Zero `node:*` imports.
 */

import {
  ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  FORBIDDEN_HEADER_PARAMS,
  MAX_JTI_LENGTH,
  OAUTH_JWT_ACCESS_TOKEN_TYP,
  WAG_DEFAULT_MAX_TTL_SECONDS,
  WAG_MAX_NICKNAME_LENGTH,
  WAG_TYP,
} from "./constants.js";
import { WagVerificationError } from "./errors.js";
import { base64urlEncode, isPublicWagJwk, isSupportedWagAlg } from "./jws.js";
import { assertValidIssuerIdentifier, isRecord } from "./ssrf.js";
import type {
  AccessTokenActorClaim,
  PrivateJwk,
  PublicJwk,
  SupportedWagAlg,
} from "./types.js";

const utf8Encoder = new TextEncoder();
const PRIVATE_JWK_FIELDS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export interface GeneratedWagKeyPair {
  alg: SupportedWagAlg;
  kid: string;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicJwk: PublicJwk;
  privateJwk: PrivateJwk;
}

export interface SignCompactJwsOptions {
  alg: SupportedWagAlg;
  key: CryptoKey | PrivateJwk;
  typ: string;
  kid?: string;
  claims: Record<string, unknown>;
  extraHeader?: Record<string, unknown>;
}

export interface SignWagTokenOptions {
  issuer: string;
  subject: string;
  audience: string;
  key: CryptoKey | PrivateJwk;
  alg?: SupportedWagAlg;
  kid?: string;
  typ?: string;
  jti?: string;
  issuedAt?: number;
  expiresAt?: number;
  ttlSeconds?: number;
  notBefore?: number;
  scope?: string | readonly string[];
  nickname?: string;
  tenant?: string;
  audTenant?: string;
  roles?: readonly string[];
  extraClaims?: Record<string, unknown>;
  allowInsecureLocalhost?: boolean;
}

export interface SignAccessTokenOptions {
  issuer: string;
  subject: string;
  audience: string;
  key: CryptoKey | PrivateJwk;
  alg?: SupportedWagAlg;
  kid?: string;
  typ?: string;
  jti?: string;
  issuedAt?: number;
  expiresAt?: number;
  ttlSeconds?: number;
  notBefore?: number;
  clientId?: string;
  scope?: string | readonly string[];
  actor?: AccessTokenActorClaim;
  extraClaims?: Record<string, unknown>;
  allowInsecureLocalhost?: boolean;
}

function isCryptoKey(value: unknown): value is CryptoKey {
  return (
    typeof value === "object" &&
    value !== null &&
    ((typeof CryptoKey !== "undefined" && value instanceof CryptoKey) ||
      ("type" in value && !("kty" in value)))
  );
}

function asBufferSource(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}

function inferAlgFromCryptoKey(key: CryptoKey): SupportedWagAlg | undefined {
  const algo = key.algorithm as { name?: string; namedCurve?: string };
  if (algo.name === "ECDSA") {
    if (algo.namedCurve === "P-256") return "ES256";
    if (algo.namedCurve === "P-384") return "ES384";
  }
  if (algo.name === "RSASSA-PKCS1-v1_5") return "RS256";
  if (algo.name === "RSA-PSS") return "PS256";
  if (algo.name === "Ed25519") return "EdDSA";
  return undefined;
}

function serializeScopeInput(
  scope: string | readonly string[] | undefined,
): string | undefined {
  if (scope === undefined) return undefined;
  if (typeof scope === "string") {
    const normalized = scope.trim().split(/\s+/).filter(Boolean).join(" ");
    return normalized.length > 0 ? normalized : undefined;
  }
  if (!Array.isArray(scope)) {
    throw new WagVerificationError(
      "invalid_request",
      "scope must be a string or string array",
    );
  }
  const tokens: string[] = [];
  for (const entry of scope) {
    if (typeof entry !== "string") {
      throw new WagVerificationError(
        "invalid_request",
        "scope array entries must be strings",
      );
    }
    for (const part of entry.trim().split(/\s+/)) {
      if (part.length > 0) tokens.push(part);
    }
  }
  return tokens.length > 0 ? tokens.join(" ") : undefined;
}

function sanitizePublicJwkObject(
  raw: Record<string, unknown>,
  options: { kid?: string; alg?: SupportedWagAlg } = {},
): PublicJwk {
  const candidate: Record<string, unknown> = { ...raw };
  for (const field of PRIVATE_JWK_FIELDS) {
    delete candidate[field];
  }
  delete candidate.key_ops;
  delete candidate.ext;
  candidate.use = "sig";

  const resolvedKid =
    options.kid ?? (typeof raw.kid === "string" ? raw.kid : undefined);
  if (resolvedKid !== undefined) {
    candidate.kid = resolvedKid;
  }

  const resolvedAlg =
    options.alg ?? (isSupportedWagAlg(raw.alg) ? raw.alg : undefined);
  if (resolvedAlg !== undefined) {
    candidate.alg = resolvedAlg;
  }

  if (!isPublicWagJwk(candidate)) {
    throw new WagVerificationError(
      "jwks_invalid",
      "Key cannot be exported as a valid public asymmetric WAG JWK",
    );
  }

  const base: Partial<PublicJwk> = {
    use: "sig",
    ...(candidate.kid !== undefined ? { kid: candidate.kid } : {}),
    ...(candidate.alg !== undefined ? { alg: candidate.alg } : {}),
  };

  if (candidate.kty === "EC") {
    return {
      kty: "EC",
      crv: candidate.crv,
      x: candidate.x,
      y: candidate.y,
      ...base,
    };
  }
  if (candidate.kty === "RSA") {
    return {
      kty: "RSA",
      n: candidate.n,
      e: candidate.e,
      ...base,
    };
  }
  return {
    kty: "OKP",
    crv: "Ed25519",
    x: candidate.x,
    ...base,
  };
}

/**
 * Generates an extractable asymmetric WebCrypto keypair and corresponding
 * `publicJwk` / `privateJwk` for one of {@link SUPPORTED_WAG_ALGS}.
 */
export async function generateWagKeyPair(
  alg: SupportedWagAlg = "ES256",
  options: { kid?: string } = {},
): Promise<GeneratedWagKeyPair> {
  if (!isSupportedWagAlg(alg)) {
    throw new WagVerificationError(
      "jwt_alg_rejected",
      `Unsupported WAG signing algorithm "${String(alg)}"`,
    );
  }

  const kid = options.kid ?? globalThis.crypto.randomUUID();
  if (typeof kid !== "string" || kid.length === 0 || kid.length > 256) {
    throw new WagVerificationError(
      "invalid_request",
      "kid must be a non-empty string up to 256 characters",
    );
  }

  let pair: CryptoKeyPair;
  switch (alg) {
    case "ES256":
      pair = await globalThis.crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      );
      break;
    case "ES384":
      pair = await globalThis.crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-384" },
        true,
        ["sign", "verify"],
      );
      break;
    case "RS256":
      pair = await globalThis.crypto.subtle.generateKey(
        {
          name: "RSASSA-PKCS1-v1_5",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["sign", "verify"],
      );
      break;
    case "PS256":
      pair = await globalThis.crypto.subtle.generateKey(
        {
          name: "RSA-PSS",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["sign", "verify"],
      );
      break;
    case "EdDSA":
      pair = (await globalThis.crypto.subtle.generateKey(
        { name: "Ed25519" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      break;
  }

  const rawPub = (await globalThis.crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  )) as Record<string, unknown>;
  const rawPriv = (await globalThis.crypto.subtle.exportKey(
    "jwk",
    pair.privateKey,
  )) as Record<string, unknown>;

  const publicJwk = sanitizePublicJwkObject(rawPub, { kid, alg });

  const cleanPriv: Record<string, unknown> = { ...rawPriv };
  delete cleanPriv.key_ops;
  delete cleanPriv.ext;

  const privateJwk: PrivateJwk = {
    ...(cleanPriv as unknown as PrivateJwk),
    kid,
    alg,
    use: "sig",
  };

  return {
    alg,
    kid,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicJwk,
    privateJwk,
  };
}

/**
 * Exports an extractable `CryptoKey` or `JsonWebKey` as a sanitized {@link PublicJwk}
 * with all private parameters, `key_ops`, and `ext` stripped and `use: "sig"` set.
 */
export async function exportPublicJwk(
  key: CryptoKey | JsonWebKey,
  options: { kid?: string; alg?: SupportedWagAlg } = {},
): Promise<PublicJwk> {
  if (options.alg !== undefined && !isSupportedWagAlg(options.alg)) {
    throw new WagVerificationError(
      "jwt_alg_rejected",
      `Unsupported WAG algorithm "${String(options.alg)}"`,
    );
  }

  let raw: Record<string, unknown>;
  if (isCryptoKey(key)) {
    const exported = await globalThis.crypto.subtle.exportKey("jwk", key);
    raw = exported as unknown as Record<string, unknown>;
  } else if (isRecord(key)) {
    raw = key;
  } else {
    throw new WagVerificationError(
      "jwks_invalid",
      "Key must be an extractable CryptoKey or JsonWebKey object",
    );
  }

  return sanitizePublicJwkObject(raw, options);
}

async function importPrivateKeyForAlg(
  jwk: PrivateJwk,
  alg: SupportedWagAlg,
): Promise<CryptoKey> {
  if (!isRecord(jwk) || typeof jwk.d !== "string" || jwk.d.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "Signing JWK must contain private key material",
    );
  }
  const cleanJwk: JsonWebKey = { ...jwk };
  delete cleanJwk.key_ops;
  delete cleanJwk.ext;
  delete cleanJwk.alg;

  switch (alg) {
    case "ES256":
      if (jwk.kty !== "EC" || jwk.crv !== "P-256") {
        throw new WagVerificationError(
          "jwt_alg_rejected",
          "ES256 requires an EC P-256 private JWK",
        );
      }
      return globalThis.crypto.subtle.importKey(
        "jwk",
        cleanJwk,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"],
      );
    case "ES384":
      if (jwk.kty !== "EC" || jwk.crv !== "P-384") {
        throw new WagVerificationError(
          "jwt_alg_rejected",
          "ES384 requires an EC P-384 private JWK",
        );
      }
      return globalThis.crypto.subtle.importKey(
        "jwk",
        cleanJwk,
        { name: "ECDSA", namedCurve: "P-384" },
        false,
        ["sign"],
      );
    case "RS256":
      if (jwk.kty !== "RSA") {
        throw new WagVerificationError(
          "jwt_alg_rejected",
          "RS256 requires an RSA private JWK",
        );
      }
      return globalThis.crypto.subtle.importKey(
        "jwk",
        cleanJwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["sign"],
      );
    case "PS256":
      if (jwk.kty !== "RSA") {
        throw new WagVerificationError(
          "jwt_alg_rejected",
          "PS256 requires an RSA private JWK",
        );
      }
      return globalThis.crypto.subtle.importKey(
        "jwk",
        cleanJwk,
        { name: "RSA-PSS", hash: "SHA-256" },
        false,
        ["sign"],
      );
    case "EdDSA":
      if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") {
        throw new WagVerificationError(
          "jwt_alg_rejected",
          "EdDSA requires an OKP Ed25519 private JWK",
        );
      }
      return globalThis.crypto.subtle.importKey(
        "jwk",
        cleanJwk,
        { name: "Ed25519" },
        false,
        ["sign"],
      );
  }
}

/**
 * Signs a 3-segment compact JWS using pure WebCrypto (`globalThis.crypto.subtle`).
 */
export async function signCompactJws(
  options: SignCompactJwsOptions,
): Promise<string> {
  if (!isSupportedWagAlg(options.alg)) {
    throw new WagVerificationError(
      "jwt_alg_rejected",
      `Unsupported JWS algorithm "${String(options.alg)}"`,
    );
  }
  if (typeof options.typ !== "string" || options.typ.trim().length === 0) {
    throw new WagVerificationError(
      "jwt_typ_invalid",
      "JWS typ must be a non-empty string",
    );
  }
  if (
    options.kid !== undefined &&
    (typeof options.kid !== "string" ||
      options.kid.length === 0 ||
      options.kid.length > 256)
  ) {
    throw new WagVerificationError(
      "jwt_header_invalid",
      "JWS kid must be a non-empty string up to 256 characters",
    );
  }

  if (options.extraHeader) {
    for (const forbidden of [...FORBIDDEN_HEADER_PARAMS, "crit"]) {
      if (options.extraHeader[forbidden] !== undefined) {
        throw new WagVerificationError(
          "jwt_header_forbidden",
          `Forbidden JWT header parameter "${forbidden}"`,
        );
      }
    }
  }

  const header: Record<string, unknown> = {
    ...(options.extraHeader ?? {}),
    alg: options.alg,
    typ: options.typ,
    ...(options.kid !== undefined ? { kid: options.kid } : {}),
  };

  const signingKey = isCryptoKey(options.key)
    ? options.key
    : await importPrivateKeyForAlg(options.key, options.alg);

  const encodedHeader = base64urlEncode(
    utf8Encoder.encode(JSON.stringify(header)),
  );
  const encodedPayload = base64urlEncode(
    utf8Encoder.encode(JSON.stringify(options.claims)),
  );
  const signingInput = utf8Encoder.encode(`${encodedHeader}.${encodedPayload}`);
  const data = asBufferSource(signingInput);

  let sigBuf: ArrayBuffer;
  switch (options.alg) {
    case "ES256":
      sigBuf = await globalThis.crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey,
        data,
      );
      break;
    case "ES384":
      sigBuf = await globalThis.crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-384" },
        signingKey,
        data,
      );
      break;
    case "RS256":
      sigBuf = await globalThis.crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        signingKey,
        data,
      );
      break;
    case "PS256":
      sigBuf = await globalThis.crypto.subtle.sign(
        { name: "RSA-PSS", saltLength: 32 },
        signingKey,
        data,
      );
      break;
    case "EdDSA":
      sigBuf = await globalThis.crypto.subtle.sign("Ed25519", signingKey, data);
      break;
  }

  return `${encodedHeader}.${encodedPayload}.${base64urlEncode(new Uint8Array(sigBuf))}`;
}

function resolveSigningTimeWindow(
  options: {
    issuedAt?: number;
    expiresAt?: number;
    ttlSeconds?: number;
    notBefore?: number;
  },
  defaultTtl: number,
  maxTtl: number,
  label: string,
): { iat: number; exp: number; nbf?: number } {
  const iat = options.issuedAt ?? Math.floor(Date.now() / 1000);
  if (typeof iat !== "number" || !Number.isInteger(iat)) {
    throw new WagVerificationError(
      "claims_invalid",
      `${label} issuedAt must be an integer unix timestamp`,
    );
  }

  let exp: number;
  if (options.expiresAt !== undefined) {
    if (
      typeof options.expiresAt !== "number" ||
      !Number.isInteger(options.expiresAt)
    ) {
      throw new WagVerificationError(
        "claims_invalid",
        `${label} expiresAt must be an integer unix timestamp`,
      );
    }
    exp = options.expiresAt;
  } else {
    const ttl = options.ttlSeconds ?? defaultTtl;
    if (typeof ttl !== "number" || !Number.isInteger(ttl)) {
      throw new WagVerificationError(
        "claims_invalid",
        `${label} ttlSeconds must be an integer`,
      );
    }
    exp = iat + ttl;
  }

  const lifetime = exp - iat;
  if (lifetime < 1 || lifetime > maxTtl) {
    throw new WagVerificationError(
      "token_ttl_exceeded",
      `${label} lifetime (${lifetime}s) must be between 1 and ${maxTtl} seconds`,
    );
  }

  if (
    options.notBefore !== undefined &&
    (typeof options.notBefore !== "number" || !Number.isInteger(options.notBefore))
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `${label} notBefore must be an integer unix timestamp`,
    );
  }

  return {
    iat,
    exp,
    ...(options.notBefore !== undefined ? { nbf: options.notBefore } : {}),
  };
}

function resolveAlgAndKid(
  key: CryptoKey | PrivateJwk,
  alg?: SupportedWagAlg,
  kid?: string,
): { alg: SupportedWagAlg; kid?: string } {
  const resolvedAlg =
    alg ??
    (isCryptoKey(key) ? inferAlgFromCryptoKey(key) : key.alg) ??
    "ES256";
  const resolvedKid = kid ?? (isCryptoKey(key) ? undefined : key.kid);
  return { alg: resolvedAlg, ...(resolvedKid !== undefined ? { kid: resolvedKid } : {}) };
}

/**
 * Signs a conformant Workload Authorization Grant (`oauth-wag+jwt`) assertion.
 */
export async function signWagToken(
  options: SignWagTokenOptions,
): Promise<string> {
  const iss = assertValidIssuerIdentifier(options.issuer, {
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

  if (typeof options.subject !== "string" || options.subject.trim().length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG subject must be a non-empty string",
    );
  }
  if (
    typeof options.audience !== "string" ||
    options.audience.trim().length === 0
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG audience must be a non-empty string",
    );
  }

  const jti = options.jti ?? globalThis.crypto.randomUUID();
  if (
    typeof jti !== "string" ||
    jti.length === 0 ||
    jti.length > MAX_JTI_LENGTH
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `WAG jti must be a non-empty string up to ${MAX_JTI_LENGTH} characters`,
    );
  }

  if (options.nickname !== undefined) {
    if (
      typeof options.nickname !== "string" ||
      CONTROL_CHAR_RE.test(options.nickname) ||
      Array.from(options.nickname).length > WAG_MAX_NICKNAME_LENGTH
    ) {
      throw new WagVerificationError(
        "claims_invalid",
        `WAG nickname must be a string up to ${WAG_MAX_NICKNAME_LENGTH} code points without control characters`,
      );
    }
  }

  const { iat, exp, nbf } = resolveSigningTimeWindow(
    options,
    60,
    WAG_DEFAULT_MAX_TTL_SECONDS,
    "WAG assertion",
  );
  const scopeStr = serializeScopeInput(options.scope);
  const { alg, kid } = resolveAlgAndKid(options.key, options.alg, options.kid);

  const claims: Record<string, unknown> = {
    ...(options.extraClaims ?? {}),
    iss,
    sub: options.subject,
    aud: options.audience,
    iat,
    exp,
    jti,
    ...(nbf !== undefined ? { nbf } : {}),
    ...(scopeStr !== undefined ? { scope: scopeStr } : {}),
    ...(options.nickname !== undefined ? { nickname: options.nickname } : {}),
    ...(options.tenant !== undefined ? { tenant: options.tenant } : {}),
    ...(options.audTenant !== undefined ? { aud_tenant: options.audTenant } : {}),
    ...(options.roles !== undefined ? { roles: [...options.roles] } : {}),
  };

  return signCompactJws({
    alg,
    key: options.key,
    typ: options.typ ?? WAG_TYP,
    ...(kid !== undefined ? { kid } : {}),
    claims,
  });
}

/**
 * Signs an RFC 9068 OAuth 2.0 JWT Access Token (`typ: "at+jwt"`).
 */
export async function signAccessToken(
  options: SignAccessTokenOptions,
): Promise<string> {
  const iss = assertValidIssuerIdentifier(options.issuer, {
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

  if (typeof options.subject !== "string" || options.subject.trim().length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "Access token subject must be a non-empty string",
    );
  }
  if (
    typeof options.audience !== "string" ||
    options.audience.trim().length === 0
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      "Access token audience must be a non-empty string",
    );
  }

  const jti = options.jti ?? globalThis.crypto.randomUUID();
  if (
    typeof jti !== "string" ||
    jti.length === 0 ||
    jti.length > MAX_JTI_LENGTH
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `Access token jti must be a non-empty string up to ${MAX_JTI_LENGTH} characters`,
    );
  }

  if (options.actor !== undefined) {
    if (
      !isRecord(options.actor) ||
      typeof options.actor.sub !== "string" ||
      options.actor.sub.length === 0
    ) {
      throw new WagVerificationError(
        "claims_invalid",
        "Access token actor claim must contain a non-empty sub string",
      );
    }
  }

  const { iat, exp, nbf } = resolveSigningTimeWindow(
    options,
    300,
    ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
    "Access token",
  );
  const scopeStr = serializeScopeInput(options.scope);
  const { alg, kid } = resolveAlgAndKid(options.key, options.alg, options.kid);

  const claims: Record<string, unknown> = {
    ...(options.extraClaims ?? {}),
    iss,
    sub: options.subject,
    aud: options.audience,
    iat,
    exp,
    jti,
    ...(nbf !== undefined ? { nbf } : {}),
    ...(options.clientId !== undefined ? { client_id: options.clientId } : {}),
    ...(scopeStr !== undefined ? { scope: scopeStr } : {}),
    ...(options.actor !== undefined ? { act: options.actor } : {}),
  };

  return signCompactJws({
    alg,
    key: options.key,
    typ: options.typ ?? OAUTH_JWT_ACCESS_TOKEN_TYP,
    ...(kid !== undefined ? { kid } : {}),
    claims,
  });
}
