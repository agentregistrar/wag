/**
 * Drop-in OAuth 2.0 `POST /token` Authorization Server handler for Workload
 * Authorization Grants (RFC 7523 `jwt-bearer`, RFC 8707 `resource`, WAG §5/§7).
 */

import {
  ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  DEFAULT_MAX_TOKEN_REQUEST_BYTES,
  WAG_GRANT_TYPE_JWT_BEARER,
} from "./constants.js";
import { JwksCache, type JwksCacheOptions } from "./discovery.js";
import { WagVerificationError, isWagVerificationError } from "./errors.js";
import { MemoryJtiReplayStore } from "./replay.js";
import { signAccessToken } from "./sign.js";
import { isRecord } from "./ssrf.js";
import type {
  AccessTokenActorClaim,
  JtiReplayStore,
  PrivateJwk,
  SupportedWagAlg,
  VerifiedWagAssertion,
} from "./types.js";
import { verifyWagToken, type VerifyWagTokenOptions } from "./verify.js";

const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });

export interface ParsedWagTokenRequest {
  grantType: string;
  assertion: string;
  resources: string[];
  resource?: string;
  requestedScopes: string[];
  rawParams: URLSearchParams;
}

export interface WagTokenIssuanceContext {
  assertion: VerifiedWagAssertion;
  request: ParsedWagTokenRequest;
  grantedScopes: string[];
  targetResource?: string;
}

export interface IssuedOAuthAccessToken {
  access_token: string;
  token_type?: string;
  expires_in?: number;
  scope?: string;
  [key: string]: unknown;
}

export interface WagTokenEndpointAccessTokenSigner {
  issuer: string;
  key: CryptoKey | PrivateJwk;
  alg?: SupportedWagAlg;
  kid?: string;
  typ?: string;
  ttlSeconds?: number;
  defaultAudience?: string;
  /**
   * Resolves the minted access token's `sub` claim. Defaults to
   * `ctx.assertion.principalKey` so multi-WIdP ASes satisfy WAG §4 without
   * cross-issuer `sub` collisions.
   */
  resolveSubject?: (ctx: WagTokenIssuanceContext) => string | Promise<string>;
  /**
   * Optionally resolves an RFC 8693 §4.1 `act` (actor) claim when issuing a
   * delegated access token. Defaults to `undefined` (no self-referential `act`).
   */
  resolveActor?: (
    ctx: WagTokenIssuanceContext,
  ) =>
    | AccessTokenActorClaim
    | undefined
    | Promise<AccessTokenActorClaim | undefined>;
  extraClaims?: (
    ctx: WagTokenIssuanceContext,
  ) => Record<string, unknown> | Promise<Record<string, unknown>>;
}

export interface WagTokenEndpointConfig extends VerifyWagTokenOptions {
  /** Optional options used when `createWagTokenEndpoint` constructs its default {@link JwksCache}. */
  jwksCacheOptions?: JwksCacheOptions;
  /** Maximum accepted `POST /token` body size in bytes (defaults to `65_536`). */
  maxBodyBytes?: number;
  /** Optional allowlist of RFC 8707 `resource` URIs. */
  allowedResources?: readonly string[];
  /** When `true`, rejects token requests without an RFC 8707 `resource` parameter. */
  requireResource?: boolean;
  /** When `true`, permits multiple `resource` parameters in a single request. */
  allowMultipleResources?: boolean;
  /** Optional allowlist of scopes this token endpoint may issue. */
  allowedScopes?: readonly string[];
  /** Optional policy hook that can narrow scopes/audience or throw `WagVerificationError`. */
  authorize?: (
    ctx: WagTokenIssuanceContext,
  ) =>
    | void
    | { scopes?: string[]; audience?: string }
    | Promise<void | { scopes?: string[]; audience?: string }>;
  /** Built-in RFC 9068 `at+jwt` access token signer. */
  accessTokenSigner?: WagTokenEndpointAccessTokenSigner;
  /** Custom token issuance callback (alternative to `accessTokenSigner`). */
  issueToken?: (
    ctx: WagTokenIssuanceContext,
  ) => IssuedOAuthAccessToken | Promise<IssuedOAuthAccessToken>;
}

export interface WagTokenEndpoint {
  handle(
    request: Request,
    overrides?: Partial<WagTokenEndpointConfig>,
  ): Promise<Response>;
  readonly jwksCache: JwksCache;
  readonly replayStore: JtiReplayStore | null;
}

async function readBoundedTextBody(
  request: Request,
  maxBytes: number,
): Promise<string> {
  const contentLength = request.headers.get("content-length");
  if (
    contentLength !== null &&
    /^\d+$/.test(contentLength.trim()) &&
    Number(contentLength.trim()) > maxBytes
  ) {
    throw new WagVerificationError(
      "invalid_request",
      `Token request body exceeds ${maxBytes} byte limit`,
    );
  }

  let bytes: Uint8Array;
  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new WagVerificationError(
              "invalid_request",
              `Token request body exceeds ${maxBytes} byte limit`,
            );
          }
          chunks.push(value);
        }
      }
    } catch (error) {
      if (error instanceof WagVerificationError) throw error;
      throw new WagVerificationError(
        "invalid_request",
        "Failed to read token request body",
        { cause: error },
      );
    } finally {
      reader.releaseLock();
    }

    bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    let buffer: ArrayBuffer;
    try {
      buffer = await request.arrayBuffer();
    } catch (error) {
      throw new WagVerificationError(
        "invalid_request",
        "Failed to read token request body",
        { cause: error },
      );
    }
    if (buffer.byteLength > maxBytes) {
      throw new WagVerificationError(
        "invalid_request",
        `Token request body exceeds ${maxBytes} byte limit`,
      );
    }
    bytes = new Uint8Array(buffer);
  }

  try {
    return utf8DecoderFatal.decode(bytes);
  } catch (error) {
    throw new WagVerificationError(
      "invalid_request",
      "Token request body must be valid UTF-8",
      { cause: error },
    );
  }
}

/**
 * Parses and validates an RFC 7523 `POST /token` `application/x-www-form-urlencoded`
 * request carrying a Workload Authorization Grant `assertion`.
 */
export async function parseWagTokenRequest(
  request: Request,
  options: { maxBodyBytes?: number } = {},
): Promise<ParsedWagTokenRequest> {
  if (request.method.toUpperCase() !== "POST") {
    throw new WagVerificationError(
      "invalid_request",
      "Token endpoint requires HTTP POST",
    );
  }

  const contentType = request.headers.get("content-type") ?? "";
  if (
    !contentType.trim().toLowerCase().startsWith("application/x-www-form-urlencoded")
  ) {
    throw new WagVerificationError(
      "invalid_request",
      "Token endpoint requires Content-Type: application/x-www-form-urlencoded",
    );
  }

  const maxBodyBytes =
    options.maxBodyBytes ?? DEFAULT_MAX_TOKEN_REQUEST_BYTES;
  const rawBody = await readBoundedTextBody(request, maxBodyBytes);
  const params = new URLSearchParams(rawBody);

  for (const key of ["grant_type", "assertion", "scope"] as const) {
    if (params.getAll(key).length > 1) {
      throw new WagVerificationError(
        "invalid_request",
        `Duplicate "${key}" parameter is not permitted`,
      );
    }
  }

  const grantType = params.get("grant_type") ?? "";
  if (grantType.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      'Missing required "grant_type" parameter',
    );
  }
  if (grantType !== WAG_GRANT_TYPE_JWT_BEARER) {
    throw new WagVerificationError(
      "unsupported_grant_type",
      `Unsupported grant_type "${grantType}"`,
    );
  }

  const assertion = (params.get("assertion") ?? "").trim();
  if (assertion.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      'Missing required "assertion" parameter',
    );
  }

  const rawResources = params.getAll("resource");
  const resources: string[] = [];
  for (const r of rawResources) {
    let parsed: URL;
    try {
      parsed = new URL(r);
    } catch {
      throw new WagVerificationError(
        "invalid_target",
        `Invalid RFC 8707 resource URI "${r}"`,
      );
    }
    if (parsed.hash !== "" || r.includes("#")) {
      throw new WagVerificationError(
        "invalid_target",
        `Invalid RFC 8707 resource URI "${r}": fragment is forbidden`,
      );
    }
    resources.push(r);
  }

  const rawScope = params.get("scope");
  const requestedScopes =
    rawScope === null
      ? []
      : [...new Set(rawScope.split(/\s+/).map((s) => s.trim()).filter(Boolean))];

  return {
    grantType,
    assertion,
    resources,
    ...(resources[0] !== undefined ? { resource: resources[0] } : {}),
    requestedScopes,
    rawParams: params,
  };
}

function stripTrailingSlashes(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

function matchesAllowedResource(
  resource: string,
  allowedResources: readonly string[],
): boolean {
  const normalized = stripTrailingSlashes(resource);
  for (const candidate of allowedResources) {
    if (candidate === resource || stripTrailingSlashes(candidate) === normalized) {
      return true;
    }
  }
  return false;
}

/**
 * Handles a single WAG `POST /token` request and returns an RFC 6749 §5.1/§5.2
 * and WAG §5/§7 compliant JSON `Response`.
 */
export async function handleWagTokenRequest(
  request: Request,
  config: WagTokenEndpointConfig,
): Promise<Response> {
  try {
    if (!config.accessTokenSigner && !config.issueToken) {
      throw new WagVerificationError(
        "exchange_failed",
        "Token endpoint requires either accessTokenSigner or issueToken",
        { oauthError: "server_error", status: 500 },
      );
    }

    const parsedRequest = await parseWagTokenRequest(request, {
      maxBodyBytes: config.maxBodyBytes,
    });

    if (config.requireResource && parsedRequest.resources.length === 0) {
      throw new WagVerificationError(
        "invalid_target",
        'Missing required "resource" parameter',
      );
    }
    if (
      parsedRequest.resources.length > 1 &&
      config.allowMultipleResources !== true
    ) {
      throw new WagVerificationError(
        "invalid_target",
        "Multiple resource parameters are not permitted",
      );
    }
    if (config.allowedResources) {
      for (const res of parsedRequest.resources) {
        if (!matchesAllowedResource(res, config.allowedResources)) {
          throw new WagVerificationError(
            "invalid_target",
            `Requested resource "${res}" is not permitted`,
          );
        }
      }
    }

    const assertion = await verifyWagToken(parsedRequest.assertion, config);

    let grantedScopes: string[];
    if (parsedRequest.requestedScopes.length > 0) {
      if (config.allowedScopes !== undefined) {
        for (const s of parsedRequest.requestedScopes) {
          if (!config.allowedScopes.includes(s)) {
            throw new WagVerificationError(
              "invalid_scope",
              `Requested scope "${s}" is not permitted`,
            );
          }
        }
      }
      grantedScopes = [...parsedRequest.requestedScopes];
    } else if (config.allowedScopes !== undefined) {
      grantedScopes = assertion.scopes.filter((s) =>
        config.allowedScopes!.includes(s),
      );
    } else {
      grantedScopes = [...assertion.scopes];
    }

    const ctx: WagTokenIssuanceContext = {
      assertion,
      request: parsedRequest,
      grantedScopes,
      ...(parsedRequest.resource !== undefined
        ? { targetResource: parsedRequest.resource }
        : {}),
    };

    const policyOverride = config.authorize
      ? await config.authorize(ctx)
      : undefined;

    if (policyOverride?.scopes !== undefined) {
      ctx.grantedScopes = [...policyOverride.scopes];
    }

    let responseBody: Record<string, unknown>;
    if (config.issueToken) {
      const issued = await config.issueToken(ctx);
      if (issued.refresh_token !== undefined) {
        throw new WagVerificationError(
          "exchange_failed",
          "WAG §5 prohibits issuing refresh_token from a Workload Authorization Grant",
          { oauthError: "server_error", status: 500 },
        );
      }
      const { refresh_token: _omitRefresh, ...rest } = issued;
      responseBody = {
        ...rest,
        token_type: issued.token_type ?? "Bearer",
      };
    } else {
      const signer = config.accessTokenSigner!;
      const targetAudience =
        policyOverride?.audience ??
        ctx.targetResource ??
        signer.defaultAudience;
      if (
        typeof targetAudience !== "string" ||
        targetAudience.trim().length === 0
      ) {
        throw new WagVerificationError(
          "invalid_target",
          "No target resource or defaultAudience available for access token issuance",
        );
      }

      let ttlSeconds = 300;
      if (signer.ttlSeconds !== undefined) {
        if (
          typeof signer.ttlSeconds !== "number" ||
          !Number.isInteger(signer.ttlSeconds) ||
          signer.ttlSeconds < 1 ||
          signer.ttlSeconds > ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS
        ) {
          throw new WagVerificationError(
            "invalid_request",
            `Invalid accessTokenSigner.ttlSeconds: must be an integer between 1 and ${ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS}`,
          );
        }
        ttlSeconds = signer.ttlSeconds;
      }

      const subject = signer.resolveSubject
        ? await signer.resolveSubject(ctx)
        : assertion.principalKey;
      if (typeof subject !== "string" || subject.trim().length === 0) {
        throw new WagVerificationError(
          "invalid_request",
          "Resolved access token subject must be a non-empty string",
        );
      }

      const actor = signer.resolveActor
        ? await signer.resolveActor(ctx)
        : undefined;
      if (
        actor !== undefined &&
        (!isRecord(actor) ||
          typeof actor.sub !== "string" ||
          actor.sub.length === 0)
      ) {
        throw new WagVerificationError(
          "invalid_request",
          "Resolved access token actor claim must contain a non-empty sub string",
        );
      }

      const extraClaims = signer.extraClaims
        ? await signer.extraClaims(ctx)
        : undefined;

      const accessToken = await signAccessToken({
        issuer: signer.issuer,
        subject,
        audience: targetAudience,
        key: signer.key,
        alg: signer.alg,
        kid: signer.kid,
        typ: signer.typ,
        ...(config.nowSeconds !== undefined
          ? { issuedAt: Math.floor(config.nowSeconds) }
          : {}),
        ttlSeconds,
        scope: ctx.grantedScopes,
        ...(actor !== undefined ? { actor } : {}),
        ...(extraClaims !== undefined ? { extraClaims } : {}),
        allowInsecureLocalhost: config.allowInsecureLocalhost,
      });

      responseBody = {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: ttlSeconds,
        ...(ctx.grantedScopes.length > 0
          ? { scope: ctx.grantedScopes.join(" ") }
          : {}),
      };
    }

    return new Response(JSON.stringify(responseBody), {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        pragma: "no-cache",
      },
    });
  } catch (err) {
    if (isWagVerificationError(err)) {
      return err.toTokenEndpointResponse();
    }
    return new WagVerificationError(
      "exchange_failed",
      err instanceof Error ? err.message : "Token request failed",
      { oauthError: "server_error", status: 500, cause: err },
    ).toTokenEndpointResponse();
  }
}

/**
 * Creates a reusable WAG Authorization Server `POST /token` endpoint handler
 * with a shared {@link JwksCache} and default bounded {@link MemoryJtiReplayStore}
 * (pass `replayStore: null` to opt out).
 */
export function createWagTokenEndpoint(
  config: WagTokenEndpointConfig,
): WagTokenEndpoint {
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

  const baseConfig: WagTokenEndpointConfig = {
    ...config,
    jwksCache,
    replayStore,
  };

  return {
    jwksCache,
    replayStore,
    async handle(request, overrides) {
      const merged: WagTokenEndpointConfig = {
        ...baseConfig,
        ...(overrides ?? {}),
      };
      currentNowMs =
        merged.nowSeconds !== undefined ? merged.nowSeconds * 1000 : Date.now();
      return handleWagTokenRequest(request, merged);
    },
  };
}
