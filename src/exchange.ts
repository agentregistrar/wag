/**
 * Client / agent OAuth 2.0 exchange helpers for Workload Authorization Grants:
 * - {@link exchangeWagGrant}: client-free RFC 7523 `jwt-bearer` grant exchange
 * - {@link exchangeTokenForWag}: RFC 8693 `token-exchange` (both access-token -> WAG
 *   and 1-step transitive WAG -> WAG)
 */

import {
  DEFAULT_FETCH_TIMEOUT_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  OAUTH_ACCESS_TOKEN_TYPE,
  WAG_GRANT_TYPE_JWT_BEARER,
  WAG_GRANT_TYPE_TOKEN_EXCHANGE,
  WAG_TOKEN_TYPE,
} from "./constants.js";
import {
  WagVerificationError,
  type WagErrorCode,
  type WagOAuthErrorCode,
} from "./errors.js";
import {
  assertSafeUrl,
  isRecord,
  readBoundedJsonResponse,
  type SafeUrlOptions,
} from "./ssrf.js";

export interface WagTokenResponse {
  access_token: string;
  token_type: string;
  expires_in?: number;
  scope?: string;
  issued_token_type?: string;
  [key: string]: unknown;
}

export interface ExchangeWagGrantOptions extends SafeUrlOptions {
  /** Authorization server OAuth 2.0 token endpoint URL. */
  tokenEndpoint: string;
  /** Signed Workload Authorization Grant JWT (`oauth-wag+jwt`). */
  assertion: string;
  /** Optional RFC 8707 target resource URI. */
  resource?: string;
  /** Optional requested scope(s) (space-delimited string or string array). */
  scope?: string | readonly string[];
  /** Optional extra form parameters. */
  extraParams?: Record<string, string>;
  /** Optional extra request headers. */
  headers?: Record<string, string>;
  /** Optional `fetch` implementation. */
  fetch?: typeof fetch;
  /** Request timeout in milliseconds. Defaults to `5_000`. */
  timeoutMs?: number;
}

export interface ExchangeTokenForWagOptions extends SafeUrlOptions {
  /** Authorization server / WIdP OAuth 2.0 token endpoint URL. */
  tokenEndpoint: string;
  /** Input token to exchange (an OAuth access token OR an inbound WAG for 1-step transitive federation). */
  subjectToken: string;
  /**
   * RFC 8693 `subject_token_type`.
   * Defaults to `"urn:ietf:params:oauth:token-type:access_token"`.
   * Pass `WAG_TOKEN_TYPE` (`"urn:ietf:params:oauth:token-type:wag"`) for
   * 1-step transitive WAG -> WAG federation.
   */
  subjectTokenType?: string;
  /** Target downstream authorization server or MCP audience (`audience`). */
  audience?: string;
  /** Optional RFC 8707 target resource URI (`resource`). */
  resource?: string;
  /** Optional requested scope(s). */
  scope?: string | readonly string[];
  /**
   * RFC 8693 `requested_token_type`.
   * Defaults to `WAG_TOKEN_TYPE` (`"urn:ietf:params:oauth:token-type:wag"`).
   */
  requestedTokenType?: string;
  /**
   * Optional RFC 8693 `actor_token` (for example, an inbound WAG acting as the
   * delegating actor in delegation composition).
   */
  actorToken?: string;
  /**
   * RFC 8693 `actor_token_type`. Defaults to `WAG_TOKEN_TYPE`
   * (`"urn:ietf:params:oauth:token-type:wag"`) when `actorToken` is provided.
   */
  actorTokenType?: string;
  /** Optional `Authorization` header value if the token endpoint requires caller auth. */
  authorization?: string;
  /** Optional extra form parameters. */
  extraParams?: Record<string, string>;
  /** Optional extra request headers. */
  headers?: Record<string, string>;
  /** Optional `fetch` implementation. */
  fetch?: typeof fetch;
  /** Request timeout in milliseconds. Defaults to `5_000`. */
  timeoutMs?: number;
}

function serializeScope(
  scope: string | readonly string[] | undefined,
): string | undefined {
  if (scope === undefined) return undefined;
  if (typeof scope === "string") {
    const trimmed = scope.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  const joined = scope
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .join(" ");
  return joined.length > 0 ? joined : undefined;
}

function mapRemoteOAuthError(
  status: number,
  body: unknown,
): WagVerificationError {
  if (isRecord(body) && typeof body.error === "string") {
    const rawError = body.error;
    const description =
      typeof body.error_description === "string" &&
      body.error_description.trim().length > 0
        ? body.error_description
        : `Token endpoint rejected request with "${rawError}"`;
    const errorUri =
      typeof body.error_uri === "string" ? body.error_uri : undefined;

    const knownOAuthErrors: readonly WagOAuthErrorCode[] = [
      "invalid_grant",
      "invalid_request",
      "invalid_scope",
      "insufficient_scope",
      "invalid_target",
      "invalid_token",
      "unsupported_grant_type",
      "server_error",
      "temporarily_unavailable",
    ];

    const matchedOAuth: WagOAuthErrorCode = (
      knownOAuthErrors as readonly string[]
    ).includes(rawError)
      ? (rawError as WagOAuthErrorCode)
      : status >= 500
        ? "server_error"
        : "invalid_grant";

    const code: WagErrorCode =
      matchedOAuth === "invalid_grant" ||
      matchedOAuth === "invalid_request" ||
      matchedOAuth === "invalid_scope" ||
      matchedOAuth === "insufficient_scope" ||
      matchedOAuth === "invalid_target" ||
      matchedOAuth === "invalid_token" ||
      matchedOAuth === "unsupported_grant_type"
        ? matchedOAuth
        : "exchange_failed";

    return new WagVerificationError(code, description, {
      oauthError: matchedOAuth,
      status,
      errorUri,
    });
  }

  return new WagVerificationError(
    "exchange_failed",
    `Token endpoint returned HTTP ${status}`,
    {
      oauthError: status >= 500 ? "server_error" : "invalid_grant",
      status,
    },
  );
}

async function postTokenForm(
  tokenEndpoint: string,
  params: URLSearchParams,
  options: {
    fetch?: typeof fetch;
    timeoutMs?: number;
    headers?: Record<string, string>;
    allowInsecureLocalhost?: boolean;
  },
): Promise<WagTokenResponse> {
  const safeUrl = assertSafeUrl(tokenEndpoint, {
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  }).toString();

  const fetchImpl = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let response: Response;
  try {
    response = await fetchImpl(safeUrl, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
        ...(options.headers ?? {}),
      },
      body: params.toString(),
      redirect: "manual",
      cache: "no-store",
      credentials: "omit",
      signal: controller.signal,
    });
  } catch (error) {
    throw new WagVerificationError(
      "exchange_failed",
      `Failed to contact token endpoint ${safeUrl}`,
      { oauthError: "temporarily_unavailable", status: 503, cause: error },
    );
  } finally {
    clearTimeout(timer);
  }

  let body: unknown;
  try {
    body = await readBoundedJsonResponse(response, {
      maxBytes: DEFAULT_MAX_RESPONSE_BYTES,
      unavailableCode: "exchange_failed",
      invalidCode: "exchange_failed",
    });
  } catch (error) {
    if (
      error instanceof WagVerificationError &&
      error.code === "response_too_large"
    ) {
      throw error;
    }
    if (!response.ok) {
      throw new WagVerificationError(
        "exchange_failed",
        `Token endpoint returned HTTP ${response.status}`,
        { status: response.status },
      );
    }
    throw error;
  }

  if (!response.ok) {
    throw mapRemoteOAuthError(response.status, body);
  }

  if (
    !isRecord(body) ||
    typeof body.access_token !== "string" ||
    body.access_token.length === 0
  ) {
    throw new WagVerificationError(
      "exchange_failed",
      "Token endpoint response is missing access_token",
      { status: 502, oauthError: "server_error" },
    );
  }

  return body as WagTokenResponse;
}

/**
 * Exchanges a Workload Authorization Grant JWT at any WAG-compatible
 * Authorization Server using the client-free RFC 7523 `jwt-bearer` grant.
 */
export async function exchangeWagGrant(
  options: ExchangeWagGrantOptions,
): Promise<WagTokenResponse> {
  const assertion = options.assertion.trim();
  if (assertion.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "assertion must be a non-empty compact JWS",
    );
  }

  const params = new URLSearchParams();
  params.set("grant_type", WAG_GRANT_TYPE_JWT_BEARER);
  params.set("assertion", assertion);

  if (options.resource) {
    params.set("resource", options.resource);
  }
  const scope = serializeScope(options.scope);
  if (scope) {
    params.set("scope", scope);
  }
  if (options.extraParams) {
    for (const [key, value] of Object.entries(options.extraParams)) {
      params.set(key, value);
    }
  }

  return postTokenForm(options.tokenEndpoint, params, {
    fetch: options.fetch,
    timeoutMs: options.timeoutMs,
    headers: options.headers,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });
}

/**
 * Exchanges an existing OAuth access token OR an inbound WAG (for 1-step
 * transitive federation) for a Workload Authorization Grant via RFC 8693
 * `token-exchange`.
 */
export async function exchangeTokenForWag(
  options: ExchangeTokenForWagOptions,
): Promise<WagTokenResponse> {
  const subjectToken = options.subjectToken.trim();
  if (subjectToken.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "subjectToken must be a non-empty string",
    );
  }

  const params = new URLSearchParams();
  params.set("grant_type", WAG_GRANT_TYPE_TOKEN_EXCHANGE);
  params.set("subject_token", subjectToken);
  params.set(
    "subject_token_type",
    options.subjectTokenType ?? OAUTH_ACCESS_TOKEN_TYPE,
  );
  params.set(
    "requested_token_type",
    options.requestedTokenType ?? WAG_TOKEN_TYPE,
  );

  if (options.audience) {
    params.set("audience", options.audience);
  }
  if (options.resource) {
    params.set("resource", options.resource);
  }
  if (options.actorToken !== undefined) {
    const actorToken = options.actorToken.trim();
    if (actorToken.length === 0) {
      throw new WagVerificationError(
        "invalid_request",
        "actorToken must be a non-empty string when provided",
      );
    }
    params.set("actor_token", actorToken);
    params.set("actor_token_type", options.actorTokenType ?? WAG_TOKEN_TYPE);
  }
  const scope = serializeScope(options.scope);
  if (scope) {
    params.set("scope", scope);
  }
  if (options.extraParams) {
    for (const [key, value] of Object.entries(options.extraParams)) {
      params.set(key, value);
    }
  }

  const headers: Record<string, string> = { ...(options.headers ?? {}) };
  if (options.authorization) {
    headers.authorization = options.authorization;
  }

  return postTokenForm(options.tokenEndpoint, params, {
    fetch: options.fetch,
    timeoutMs: options.timeoutMs,
    headers,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });
}
