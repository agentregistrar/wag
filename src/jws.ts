/**
 * Zero-dependency, pure WebCrypto compact JWS decoding and multi-algorithm
 * asymmetric signature verification (`ES256`, `ES384`, `RS256`, `PS256`, `EdDSA`).
 *
 * Strictly forbids `alg: "none"`, `HS*` symmetric algorithms, embedded key
 * headers (`jwk`, `jku`, `x5u`, `x5c`), and private key material inside JWKS.
 */

import {
  FORBIDDEN_HEADER_PARAMS,
  SUPPORTED_WAG_ALGS,
} from "./constants.js";
import { WagVerificationError } from "./errors.js";
import { isRecord } from "./ssrf.js";
import type {
  JwksInput,
  PublicJwk,
  SupportedWagAlg,
  WagHeader,
} from "./types.js";

const utf8Encoder = new TextEncoder();
const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

const PRIVATE_JWK_PARAMS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;

function asBufferSource(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}

export function base64urlDecode(segment: string): Uint8Array {
  if (!BASE64URL_RE.test(segment)) {
    throw new WagVerificationError(
      "jwt_malformed",
      "JWT segment is not valid base64url",
    );
  }
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const mod = normalized.length % 4;
  if (mod === 1) {
    throw new WagVerificationError(
      "jwt_malformed",
      "JWT segment has invalid base64url length",
    );
  }
  const padded = mod === 0 ? normalized : normalized + "=".repeat(4 - mod);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new WagVerificationError(
      "jwt_malformed",
      "Failed to base64url-decode JWT segment",
    );
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64urlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function isSupportedWagAlg(alg: unknown): alg is SupportedWagAlg {
  return (
    typeof alg === "string" &&
    (SUPPORTED_WAG_ALGS as readonly string[]).includes(alg)
  );
}

/**
 * Normalizes a JWS `typ` header per RFC 7515 §4.1.9:
 * lowercases and strips an optional leading `"application/"` prefix.
 */
export function normalizeJwtTyp(typ: string | null | undefined): string | null {
  if (typ === null || typ === undefined) return null;
  const trimmed = typ.trim().toLowerCase();
  if (trimmed.length === 0) return null;
  if (trimmed.startsWith("application/")) {
    const rest = trimmed.slice("application/".length);
    if (rest.length > 0 && !rest.includes("/")) {
      return rest;
    }
  }
  return trimmed;
}

export interface DecodedCompactJws {
  header: WagHeader;
  payload: Record<string, unknown>;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

/**
 * Decodes a 3-segment compact JWS WITHOUT verifying its signature.
 *
 * Immediately rejects malformed tokens, non-object headers/payloads, forbidden
 * key-injection headers (`jwk`, `jku`, `x5u`, `x5c`), and unsupported or
 * symmetric algorithms (`none`, `HS*`, etc.).
 */
export function decodeCompactJws(
  jwt: string,
  allowedAlgorithms: readonly SupportedWagAlg[] = SUPPORTED_WAG_ALGS,
): DecodedCompactJws {
  if (typeof jwt !== "string") {
    throw new WagVerificationError("jwt_malformed", "JWT must be a string");
  }
  const parts = jwt.split(".");
  if (
    parts.length !== 3 ||
    parts[0].length === 0 ||
    parts[1].length === 0 ||
    parts[2].length === 0
  ) {
    throw new WagVerificationError(
      "jwt_malformed",
      "JWT must be a 3-segment compact JWS",
    );
  }

  let rawHeader: unknown;
  let rawPayload: unknown;
  try {
    rawHeader = JSON.parse(utf8DecoderFatal.decode(base64urlDecode(parts[0])));
  } catch (error) {
    if (error instanceof WagVerificationError) throw error;
    throw new WagVerificationError(
      "jwt_header_invalid",
      "Failed to decode JWT protected header",
    );
  }

  if (!isRecord(rawHeader)) {
    throw new WagVerificationError(
      "jwt_header_invalid",
      "JWT protected header must be a JSON object",
    );
  }

  for (const param of FORBIDDEN_HEADER_PARAMS) {
    if (rawHeader[param] !== undefined) {
      throw new WagVerificationError(
        "jwt_header_forbidden",
        `Forbidden JWT header parameter "${param}"`,
      );
    }
  }

  if (rawHeader.crit !== undefined) {
    throw new WagVerificationError(
      "jwt_header_forbidden",
      'Unsupported critical JWT header parameter "crit"',
    );
  }

  const alg = rawHeader.alg;
  if (!isSupportedWagAlg(alg) || !allowedAlgorithms.includes(alg)) {
    throw new WagVerificationError(
      "jwt_alg_rejected",
      `Unsupported or disallowed JWT alg "${String(alg)}"`,
    );
  }

  if (
    rawHeader.typ !== undefined &&
    (typeof rawHeader.typ !== "string" || rawHeader.typ.trim().length === 0)
  ) {
    throw new WagVerificationError(
      "jwt_header_invalid",
      "JWT header typ must be a non-empty string when present",
    );
  }

  if (
    rawHeader.kid !== undefined &&
    (typeof rawHeader.kid !== "string" ||
      rawHeader.kid.length === 0 ||
      rawHeader.kid.length > 256)
  ) {
    throw new WagVerificationError(
      "jwt_header_invalid",
      "JWT header kid must be a non-empty string up to 256 characters",
    );
  }

  try {
    rawPayload = JSON.parse(utf8DecoderFatal.decode(base64urlDecode(parts[1])));
  } catch (error) {
    if (error instanceof WagVerificationError) throw error;
    throw new WagVerificationError(
      "jwt_malformed",
      "Failed to decode JWT payload",
    );
  }

  if (!isRecord(rawPayload)) {
    throw new WagVerificationError(
      "jwt_malformed",
      "JWT payload must be a JSON object",
    );
  }

  const signature = base64urlDecode(parts[2]);

  return {
    header: rawHeader as WagHeader,
    payload: rawPayload,
    signingInput: utf8Encoder.encode(`${parts[0]}.${parts[1]}`),
    signature,
  };
}

function hasPrivateJwkParam(entry: Record<string, unknown>): boolean {
  for (const param of PRIVATE_JWK_PARAMS) {
    if (entry[param] !== undefined) {
      return true;
    }
  }
  return false;
}

function isNonEmptyBase64url(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && BASE64URL_RE.test(value);
}

/**
 * Validates that a JWK is a public asymmetric signature verification key.
 * Strictly rejects any JWK containing private key material (`d`, `p`, `q`, etc.)
 * or symmetric key type (`oct`).
 */
export function isPublicWagJwk(value: unknown): value is PublicJwk {
  if (!isRecord(value)) return false;
  if (hasPrivateJwkParam(value)) return false;
  if (value.use !== undefined && value.use !== "sig") return false;
  if (
    Array.isArray(value.key_ops) &&
    !value.key_ops.includes("verify")
  ) {
    return false;
  }
  if (
    value.kid !== undefined &&
    (typeof value.kid !== "string" ||
      value.kid.length === 0 ||
      value.kid.length > 256)
  ) {
    return false;
  }
  if (value.alg !== undefined && !isSupportedWagAlg(value.alg)) {
    return false;
  }

  if (value.kty === "EC") {
    return (
      (value.crv === "P-256" || value.crv === "P-384") &&
      isNonEmptyBase64url(value.x) &&
      isNonEmptyBase64url(value.y)
    );
  }
  if (value.kty === "RSA") {
    return isNonEmptyBase64url(value.n) && isNonEmptyBase64url(value.e);
  }
  if (value.kty === "OKP") {
    return value.crv === "Ed25519" && isNonEmptyBase64url(value.x);
  }
  return false;
}

/**
 * Checks whether a validated public JWK is cryptographically compatible with a
 * specific JWS algorithm.
 */
export function isJwkCompatibleWithAlg(
  jwk: PublicJwk,
  alg: SupportedWagAlg,
): boolean {
  if (jwk.alg !== undefined && jwk.alg !== alg) {
    return false;
  }
  switch (alg) {
    case "ES256":
      return jwk.kty === "EC" && jwk.crv === "P-256";
    case "ES384":
      return jwk.kty === "EC" && jwk.crv === "P-384";
    case "RS256":
    case "PS256":
      return jwk.kty === "RSA";
    case "EdDSA":
      return jwk.kty === "OKP" && jwk.crv === "Ed25519";
  }
}

/**
 * Extracts validated public asymmetric JWKs from a JWKS document or key array.
 * Fails closed (`jwks_invalid`) if any entry contains private/symmetric key
 * material (`d`, `k`, etc.) or duplicate `kid` values.
 */
export function extractPublicJwks(
  input: JwksInput | null | undefined,
): PublicJwk[] {
  if (!input) return [];
  const rawKeys = Array.isArray(input) ? input : input.keys;
  if (!Array.isArray(rawKeys)) {
    throw new WagVerificationError(
      "jwks_invalid",
      "JWKS must contain a keys array",
    );
  }

  const keys: PublicJwk[] = [];
  const seenKids = new Set<string>();

  for (const entry of rawKeys) {
    if (isRecord(entry) && hasPrivateJwkParam(entry)) {
      throw new WagVerificationError(
        "jwks_invalid",
        "JWKS must not contain private or symmetric key material",
      );
    }
    if (!isPublicWagJwk(entry)) {
      continue;
    }
    if (entry.kid !== undefined) {
      if (seenKids.has(entry.kid)) {
        throw new WagVerificationError(
          "jwks_invalid",
          `JWKS contains duplicate kid "${entry.kid}"`,
        );
      }
      seenKids.add(entry.kid);
    }
    keys.push(sanitizePublicJwk(entry));
  }

  return keys;
}

function sanitizePublicJwk(jwk: PublicJwk): PublicJwk {
  const base: Partial<PublicJwk> = {
    ...(jwk.kid !== undefined ? { kid: jwk.kid } : {}),
    ...(jwk.alg !== undefined ? { alg: jwk.alg } : {}),
    ...(jwk.use !== undefined ? { use: "sig" as const } : {}),
  };
  if (jwk.kty === "EC") {
    return {
      kty: "EC",
      crv: jwk.crv,
      x: jwk.x,
      y: jwk.y,
      ...base,
    };
  }
  if (jwk.kty === "RSA") {
    return {
      kty: "RSA",
      n: jwk.n,
      e: jwk.e,
      ...base,
    };
  }
  return {
    kty: "OKP",
    crv: "Ed25519",
    x: jwk.x,
    ...base,
  };
}

async function importPublicKeyForAlg(
  jwk: PublicJwk,
  alg: SupportedWagAlg,
): Promise<CryptoKey> {
  switch (alg) {
    case "ES256":
      return globalThis.crypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
    case "ES384":
      return globalThis.crypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-384", x: jwk.x, y: jwk.y },
        { name: "ECDSA", namedCurve: "P-384" },
        false,
        ["verify"],
      );
    case "RS256":
      return globalThis.crypto.subtle.importKey(
        "jwk",
        { kty: "RSA", n: jwk.n, e: jwk.e },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
    case "PS256":
      return globalThis.crypto.subtle.importKey(
        "jwk",
        { kty: "RSA", n: jwk.n, e: jwk.e },
        { name: "RSA-PSS", hash: "SHA-256" },
        false,
        ["verify"],
      );
    case "EdDSA":
      return globalThis.crypto.subtle.importKey(
        "jwk",
        { kty: "OKP", crv: "Ed25519", x: jwk.x },
        { name: "Ed25519" },
        false,
        ["verify"],
      );
  }
}

/**
 * Verifies a decoded compact JWS signature against a public JWK using pure
 * WebCrypto (`globalThis.crypto.subtle`).
 */
export async function verifyJwsSignature(
  decoded: DecodedCompactJws,
  publicJwk: PublicJwk,
): Promise<boolean> {
  const alg = decoded.header.alg;
  if (!isJwkCompatibleWithAlg(publicJwk, alg)) {
    return false;
  }
  if (alg === "ES256" && decoded.signature.byteLength !== 64) {
    return false;
  }
  if (alg === "ES384" && decoded.signature.byteLength !== 96) {
    return false;
  }
  if (alg === "EdDSA" && decoded.signature.byteLength !== 64) {
    return false;
  }

  try {
    const cryptoKey = await importPublicKeyForAlg(publicJwk, alg);
    const sig = asBufferSource(decoded.signature);
    const data = asBufferSource(decoded.signingInput);

    switch (alg) {
      case "ES256":
        return await globalThis.crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-256" },
          cryptoKey,
          sig,
          data,
        );
      case "ES384":
        return await globalThis.crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-384" },
          cryptoKey,
          sig,
          data,
        );
      case "RS256":
        return await globalThis.crypto.subtle.verify(
          "RSASSA-PKCS1-v1_5",
          cryptoKey,
          sig,
          data,
        );
      case "PS256":
        return await globalThis.crypto.subtle.verify(
          { name: "RSA-PSS", saltLength: 32 },
          cryptoKey,
          sig,
          data,
        );
      case "EdDSA":
        return await globalThis.crypto.subtle.verify(
          "Ed25519",
          cryptoKey,
          sig,
          data,
        );
    }
  } catch {
    return false;
  }
}
