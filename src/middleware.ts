/**
 * Drop-in HTTP / Fetch `Request` verification helpers for Hono, Express,
 * Cloudflare Workers, Next.js, and MCP servers.
 */

import { JwksCache, type JwksCacheOptions } from "./discovery.js";
import { WagVerificationError, isWagVerificationError } from "./errors.js";
import { MemoryJtiReplayStore } from "./replay.js";
import type {
  JtiReplayStore,
  VerifiedAccessToken,
  VerifiedWagAssertion,
} from "./types.js";
import {
  verifyAccessToken,
  verifyWagToken,
  type VerifyAccessTokenOptions,
  type VerifyWagTokenOptions,
} from "./verify.js";

export type WagRequestInput =
  | Request
  | Headers
  | {
      headers?:
        | Headers
        | Record<string, string | readonly string[] | undefined>;
      authorization?: string;
    }
  | string;

export interface WagVerifierConfig extends VerifyWagTokenOptions {
  /** Optional `realm` parameter included in `WWW-Authenticate: Bearer` challenges. */
  realm?: string;
  /** Optional RFC 9728 `resource_metadata` URL included in `WWW-Authenticate: Bearer` challenges. */
  resourceMetadataUrl?: string;
  /** Optional options used when `createWagVerifier` constructs its default {@link JwksCache}. */
  jwksCacheOptions?: JwksCacheOptions;
}

export type WagRequestVerificationResult =
  | {
      ok: true;
      assertion: VerifiedWagAssertion;
      token: string;
    }
  | {
      ok: false;
      error: WagVerificationError;
      status: number;
      response: Response;
    };

export interface WagVerifier {
  /** Verifies a raw compact WAG JWT using the verifier's shared cache and replay store. */
  verify(
    jwt: string,
    overrides?: Partial<VerifyWagTokenOptions>,
  ): Promise<VerifiedWagAssertion>;
  /** Extracts and verifies a `Bearer` WAG token from a Fetch `Request` or headers object. */
  verifyRequest(
    request: WagRequestInput,
    overrides?: Partial<WagVerifierConfig>,
  ): Promise<WagRequestVerificationResult>;
  /** Shared JWKS cache owned by this verifier. */
  readonly jwksCache: JwksCache;
  /** Replay store owned by this verifier (or `null` when explicitly disabled). */
  readonly replayStore: JtiReplayStore | null;
}

export interface AccessTokenVerifierConfig extends VerifyAccessTokenOptions {
  /** Optional `realm` parameter included in `WWW-Authenticate: Bearer` challenges. */
  realm?: string;
  /** Optional RFC 9728 `resource_metadata` URL included in `WWW-Authenticate: Bearer` challenges. */
  resourceMetadataUrl?: string;
  /** Optional options used when `createAccessTokenVerifier` constructs its default {@link JwksCache}. */
  jwksCacheOptions?: JwksCacheOptions;
}

export type AccessTokenRequestVerificationResult =
  | {
      ok: true;
      accessToken: VerifiedAccessToken;
      token: string;
    }
  | {
      ok: false;
      error: WagVerificationError;
      status: number;
      response: Response;
    };

export interface AccessTokenVerifier {
  /** Verifies a raw compact RFC 9068 `at+jwt` access token using the verifier's shared cache. */
  verify(
    jwt: string,
    overrides?: Partial<VerifyAccessTokenOptions>,
  ): Promise<VerifiedAccessToken>;
  /** Extracts and verifies a `Bearer` access token from a Fetch `Request` or headers object. */
  verifyRequest(
    request: WagRequestInput,
    overrides?: Partial<AccessTokenVerifierConfig>,
  ): Promise<AccessTokenRequestVerificationResult>;
  /** Shared JWKS cache owned by this verifier. */
  readonly jwksCache: JwksCache;
  /** Optional replay store (defaults to `null` for reusable bearer access tokens). */
  readonly replayStore: JtiReplayStore | null;
}

function readAuthorizationHeader(input: WagRequestInput): string | null {
  if (typeof input === "string") return input;
  if (input === null || input === undefined) return null;

  if (typeof Headers !== "undefined" && input instanceof Headers) {
    return input.get("authorization");
  }

  const candidate = input as {
    headers?:
      | Headers
      | Record<string, string | readonly string[] | undefined>;
    get?: (name: string) => string | null;
    authorization?: unknown;
  };

  if (typeof candidate.get === "function") {
    return candidate.get("authorization");
  }

  if (candidate.headers) {
    if (
      typeof Headers !== "undefined" &&
      candidate.headers instanceof Headers
    ) {
      return candidate.headers.get("authorization");
    }
    if (
      typeof (candidate.headers as { get?: unknown }).get === "function"
    ) {
      return (candidate.headers as { get: (n: string) => string | null }).get(
        "authorization",
      );
    }
    const headerRecord = candidate.headers as Record<
      string,
      string | readonly string[] | undefined
    >;
    const raw = headerRecord.authorization ?? headerRecord.Authorization;
    if (typeof raw === "string") return raw;
    if (Array.isArray(raw) && typeof raw[0] === "string") return raw[0];
  }

  if (typeof candidate.authorization === "string") {
    return candidate.authorization;
  }

  return null;
}

function hasAuthorizationHeader(input: WagRequestInput): boolean {
  const header = readAuthorizationHeader(input);
  return header !== null && header.trim().length > 0;
}

/** Extracts a `Bearer <token>` from a `Request`, `Headers`, Express-style request, or raw header string. */
export function extractBearerToken(input: WagRequestInput): string | null {
  const header = readAuthorizationHeader(input);
  if (!header) return null;
  const trimmed = header.trim();
  if (trimmed.length === 0) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(trimmed);
  return match ? match[1] : null;
}

function escapeHeaderQuotedString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/[\r\n]/g, " ");
}

function buildErrorResponse(
  error: WagVerificationError,
  config: {
    realm?: string;
    resourceMetadataUrl?: string;
    requiredScopes?: readonly string[];
    includeErrorChallenge: boolean;
  },
): Response {
  const status = error.status;
  const headers: Record<string, string> = {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  };

  if (status === 401 || status === 403) {
    const challengeParts: string[] = [];
    if (config.realm) {
      challengeParts.push(`realm="${escapeHeaderQuotedString(config.realm)}"`);
    }
    if (config.resourceMetadataUrl) {
      challengeParts.push(
        `resource_metadata="${escapeHeaderQuotedString(config.resourceMetadataUrl)}"`,
      );
    }

    if (config.includeErrorChallenge) {
      if (status === 403) {
        challengeParts.push('error="insufficient_scope"');
        challengeParts.push(
          `error_description="${escapeHeaderQuotedString(error.message)}"`,
        );
        if (config.requiredScopes && config.requiredScopes.length > 0) {
          challengeParts.push(
            `scope="${escapeHeaderQuotedString(config.requiredScopes.join(" "))}"`,
          );
        }
      } else {
        challengeParts.push(
          `error="${escapeHeaderQuotedString(error.oauthError)}"`,
        );
        challengeParts.push(
          `error_description="${escapeHeaderQuotedString(error.message)}"`,
        );
      }
    }

    headers["www-authenticate"] =
      challengeParts.length > 0
        ? `Bearer ${challengeParts.join(", ")}`
        : "Bearer";
  }

  return new Response(JSON.stringify(error.toOAuthErrorBody()), {
    status,
    headers,
  });
}

/**
 * Verifies an incoming HTTP request carrying an `Authorization: Bearer <wag>`
 * header and returns either `{ ok: true, assertion, token }` or a ready-to-return
 * `{ ok: false, error, status, response }` with RFC 6750 / RFC 9728 headers.
 */
export async function verifyWagRequest(
  request: WagRequestInput,
  config: WagVerifierConfig,
): Promise<WagRequestVerificationResult> {
  const hasAuth = hasAuthorizationHeader(request);
  const token = extractBearerToken(request);
  if (!token) {
    const error = new WagVerificationError(
      "invalid_token",
      "Missing or malformed Authorization: Bearer <token> header",
      { oauthError: "invalid_token", status: 401 },
    );
    return {
      ok: false,
      error,
      status: error.status,
      response: buildErrorResponse(error, {
        realm: config.realm,
        resourceMetadataUrl: config.resourceMetadataUrl,
        requiredScopes: config.requiredScopes,
        includeErrorChallenge: hasAuth,
      }),
    };
  }

  try {
    const assertion = await verifyWagToken(token, config);
    return { ok: true, assertion, token };
  } catch (err) {
    const error = isWagVerificationError(err)
      ? err
      : new WagVerificationError(
          "invalid_grant",
          err instanceof Error ? err.message : "WAG verification failed",
          { cause: err },
        );
    return {
      ok: false,
      error,
      status: error.status,
      response: buildErrorResponse(error, {
        realm: config.realm,
        resourceMetadataUrl: config.resourceMetadataUrl,
        requiredScopes: config.requiredScopes,
        includeErrorChallenge: true,
      }),
    };
  }
}

/**
 * Creates a reusable WAG verifier with a shared {@link JwksCache} and default
 * bounded {@link MemoryJtiReplayStore} (pass `replayStore: null` to opt out).
 */
export function createWagVerifier(config: WagVerifierConfig): WagVerifier {
  const jwksCache =
    config.jwksCache ??
    new JwksCache({
      fetch: config.fetch,
      allowInsecureLocalhost: config.allowInsecureLocalhost,
      ...(config.jwksCacheOptions ?? {}),
    });

  let currentNowMs =
    config.nowSeconds !== undefined ? config.nowSeconds * 1000 : Date.now();

  const replayStore: JtiReplayStore | null =
    config.replayStore === undefined
      ? new MemoryJtiReplayStore({
          now: () => currentNowMs,
        })
      : config.replayStore;

  const baseConfig: WagVerifierConfig = {
    ...config,
    jwksCache,
    replayStore,
  };

  return {
    jwksCache,
    replayStore,
    async verify(jwt, overrides) {
      const merged = { ...baseConfig, ...(overrides ?? {}) };
      currentNowMs =
        merged.nowSeconds !== undefined ? merged.nowSeconds * 1000 : Date.now();
      return verifyWagToken(jwt, merged);
    },
    async verifyRequest(request, overrides) {
      const merged = { ...baseConfig, ...(overrides ?? {}) };
      currentNowMs =
        merged.nowSeconds !== undefined ? merged.nowSeconds * 1000 : Date.now();
      return verifyWagRequest(request, merged);
    },
  };
}

/**
 * Verifies an incoming HTTP request carrying an `Authorization: Bearer <at+jwt>`
 * header using {@link verifyAccessToken}, returning RFC 6750 §3.1 / RFC 9728
 * `WWW-Authenticate` challenges on failure.
 */
export async function verifyAccessTokenRequest(
  request: WagRequestInput,
  config: AccessTokenVerifierConfig,
): Promise<AccessTokenRequestVerificationResult> {
  const hasAuth = hasAuthorizationHeader(request);
  const token = extractBearerToken(request);
  if (!token) {
    const error = new WagVerificationError(
      "invalid_token",
      "Missing or malformed Authorization: Bearer <token> header",
      { oauthError: "invalid_token", status: 401 },
    );
    return {
      ok: false,
      error,
      status: error.status,
      response: buildErrorResponse(error, {
        realm: config.realm,
        resourceMetadataUrl: config.resourceMetadataUrl,
        requiredScopes: config.requiredScopes,
        includeErrorChallenge: hasAuth,
      }),
    };
  }

  try {
    const accessToken = await verifyAccessToken(token, config);
    return { ok: true, accessToken, token };
  } catch (err) {
    const error = isWagVerificationError(err)
      ? err
      : new WagVerificationError(
          "invalid_token",
          err instanceof Error ? err.message : "Access token verification failed",
          { oauthError: "invalid_token", status: 401, cause: err },
        );
    return {
      ok: false,
      error,
      status: error.status,
      response: buildErrorResponse(error, {
        realm: config.realm,
        resourceMetadataUrl: config.resourceMetadataUrl,
        requiredScopes: config.requiredScopes,
        includeErrorChallenge: true,
      }),
    };
  }
}

/**
 * Creates a reusable RFC 9068 `at+jwt` access token verifier with a shared
 * {@link JwksCache}. Unlike {@link createWagVerifier}, `replayStore` defaults
 * to `null` because bearer access tokens may be reused across multiple requests
 * within their TTL unless single-use tracking is explicitly configured.
 */
export function createAccessTokenVerifier(
  config: AccessTokenVerifierConfig,
): AccessTokenVerifier {
  const jwksCache =
    config.jwksCache ??
    new JwksCache({
      fetch: config.fetch,
      allowInsecureLocalhost: config.allowInsecureLocalhost,
      ...(config.jwksCacheOptions ?? {}),
    });

  const replayStore: JtiReplayStore | null = config.replayStore ?? null;

  const baseConfig: AccessTokenVerifierConfig = {
    ...config,
    jwksCache,
    replayStore,
  };

  return {
    jwksCache,
    replayStore,
    async verify(jwt, overrides) {
      return verifyAccessToken(jwt, { ...baseConfig, ...(overrides ?? {}) });
    },
    async verifyRequest(request, overrides) {
      return verifyAccessTokenRequest(request, {
        ...baseConfig,
        ...(overrides ?? {}),
      });
    },
  };
}
