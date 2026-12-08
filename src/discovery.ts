/**
 * RFC 8414 / OIDC issuer discovery, RFC 9728 Protected Resource Metadata,
 * and SSRF-hardened, single-flight JWKS caching with `kid`-miss cooldown.
 */

import {
  DEFAULT_FETCH_TIMEOUT_MS,
  DEFAULT_JWKS_KID_MISS_COOLDOWN_MS,
  DEFAULT_JWKS_TTL_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  SUPPORTED_WAG_ALGS,
  WAG_GRANT_PROFILE,
  WAG_GRANT_TYPE_JWT_BEARER,
} from "./constants.js";
import { WagVerificationError } from "./errors.js";
import { extractPublicJwks } from "./jws.js";
import {
  assertSafeUrl,
  isRecord,
  normalizeIssuerUrl,
  readBoundedJsonResponse,
  type SafeUrlOptions,
} from "./ssrf.js";
import type {
  ProtectedResourceMetadata,
  PublicJwk,
  SupportedWagAlg,
  WagIssuerMetadata,
} from "./types.js";

export interface DiscoveryOptions extends SafeUrlOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
  maxBytes?: number;
}

export interface DiscoverWagIssuerResult {
  issuer: string;
  jwksUri: string;
  tokenEndpoint?: string;
  discoveryUrl: string;
  metadata: WagIssuerMetadata;
}

export interface DiscoverProtectedResourceResult {
  resource: string;
  metadataUrl: string;
  metadata: ProtectedResourceMetadata;
}

/**
 * Builds the ordered, deduplicated discovery metadata URLs for a WAG issuer:
 * 1. RFC 8414 path-insertion: `${origin}/.well-known/oauth-authorization-server${path}`
 * 2. RFC 8414 path-appended: `${issuer}/.well-known/oauth-authorization-server`
 * 3. OIDC Discovery: `${issuer}/.well-known/openid-configuration`
 */
export function buildDiscoveryUrls(
  issuerUrl: string,
  options: SafeUrlOptions = {},
): string[] {
  const normalized = normalizeIssuerUrl(issuerUrl, options);
  const parsed = new URL(normalized);
  const path =
    parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");

  const candidates = [
    `${parsed.origin}/.well-known/oauth-authorization-server${path}`,
    `${normalized}/.well-known/oauth-authorization-server`,
    `${normalized}/.well-known/openid-configuration`,
  ];

  return [...new Set(candidates)];
}

async function timedFetch(
  fetchImpl: typeof fetch,
  url: string,
  timeoutMs: number,
  init: RequestInit = {},
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, {
      ...init,
      redirect: "manual",
      cache: "no-store",
      credentials: "omit",
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Discovers a WAG issuer's RFC 8414 / OIDC metadata document and validates:
 * - SSRF safety of both `issuerUrl` and returned `jwks_uri` / `token_endpoint`
 * - Exact RFC 8414 §3.3 `metadata.issuer === normalizedIssuer` match
 * - Response size <= `maxBytes` (default 256 KiB) and no redirects
 */
export async function discoverWagIssuer(
  issuerUrl: string,
  options: DiscoveryOptions = {},
): Promise<DiscoverWagIssuerResult> {
  const normalizedIssuer = normalizeIssuerUrl(issuerUrl, options);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const candidates = buildDiscoveryUrls(normalizedIssuer, options);

  let lastError = "No discovery endpoint returned valid metadata";

  for (const discoveryUrl of candidates) {
    let response: Response;
    try {
      response = await timedFetch(fetchImpl, discoveryUrl, timeoutMs, {
        method: "GET",
        headers: { accept: "application/json" },
      });
    } catch (error) {
      lastError =
        error instanceof Error ? error.message : "Network error fetching metadata";
      continue;
    }

    if (response.status < 200 || response.status > 299) {
      lastError = `HTTP ${response.status} from ${discoveryUrl}`;
      continue;
    }

    let body: unknown;
    try {
      body = await readBoundedJsonResponse(response, {
        maxBytes,
        unavailableCode: "discovery_failed",
        invalidCode: "discovery_failed",
      });
    } catch (error) {
      if (
        error instanceof WagVerificationError &&
        error.code === "response_too_large"
      ) {
        throw error;
      }
      lastError =
        error instanceof Error ? error.message : "Invalid JSON response";
      continue;
    }

    if (!isRecord(body) || typeof body.issuer !== "string") {
      lastError = `Invalid discovery metadata at ${discoveryUrl}`;
      continue;
    }

    // RFC 8414 §3.3: strict exact match on `issuer` (after trailing-slash canonicalization only if matching normalized).
    if (body.issuer !== normalizedIssuer) {
      throw new WagVerificationError(
        "issuer_metadata_mismatch",
        `Discovery metadata issuer "${body.issuer}" does not match expected issuer "${normalizedIssuer}"`,
      );
    }

    if (typeof body.jwks_uri !== "string" || body.jwks_uri.trim().length === 0) {
      lastError = `Discovery metadata at ${discoveryUrl} is missing jwks_uri`;
      continue;
    }

    const parsedJwks = assertSafeUrl(body.jwks_uri, options);
    let tokenEndpoint: string | undefined;
    if (body.token_endpoint !== undefined) {
      if (typeof body.token_endpoint !== "string") {
        throw new WagVerificationError(
          "discovery_failed",
          "Discovery metadata token_endpoint must be a string",
        );
      }
      tokenEndpoint = assertSafeUrl(body.token_endpoint, options).toString();
    }

    return {
      issuer: normalizedIssuer,
      jwksUri: parsedJwks.toString(),
      ...(tokenEndpoint !== undefined ? { tokenEndpoint } : {}),
      discoveryUrl,
      metadata: body as WagIssuerMetadata,
    };
  }

  throw new WagVerificationError(
    "discovery_failed",
    `Failed to discover WAG issuer "${normalizedIssuer}": ${lastError}`,
  );
}

export interface JwksCacheOptions extends SafeUrlOptions {
  fetch?: typeof fetch;
  /** Default cache TTL in milliseconds when `Cache-Control: max-age` is absent. Defaults to `300_000` (5 min). */
  ttlMs?: number;
  /** Minimum interval in milliseconds between forced `kid`-miss refreshes per URI. Defaults to `30_000` (30s). */
  kidMissCooldownMs?: number;
  /** HTTP timeout per JWKS/discovery fetch in milliseconds. Defaults to `5_000`. */
  timeoutMs?: number;
  /** Maximum response size in bytes. Defaults to `262_144` (256 KiB). */
  maxBytes?: number;
  /** Optional clock override returning epoch milliseconds. */
  now?: () => number;
}

interface JwksEntry {
  keys: PublicJwk[];
  fetchedAtMs: number;
  expiresAtMs: number;
}

interface DiscoveredIssuerEntry {
  jwksUri: string;
  discoveredAtMs: number;
  expiresAtMs: number;
}

function parseCacheControlMaxAgeMs(cacheControl: string | null): number | null {
  if (!cacheControl) return null;
  const match = /(?:^|,)\s*max-age\s*=\s*(\d+)/i.exec(cacheControl);
  if (!match) return null;
  const seconds = Number(match[1]);
  if (!Number.isFinite(seconds)) return null;
  const clampedSeconds = Math.min(Math.max(seconds, 30), 3600);
  return clampedSeconds * 1000;
}

/**
 * Hardened JWKS cache with:
 * - Built-in SSRF protection (blocks loopback, RFC 1918, link-local, metadata
 *   IPs unless `allowInsecureLocalhost: true`)
 * - Strict 256 KiB response cap & `redirect: "manual"`
 * - TTL caching
 * - Per-URI `kid`-miss refresh cooldown (prevents unauthenticated JWKS fetch amplification)
 * - Single-flight request coalescing for concurrent fetches
 */
export class JwksCache {
  readonly #fetch: typeof fetch;
  readonly #ttlMs: number;
  readonly #kidMissCooldownMs: number;
  readonly #timeoutMs: number;
  readonly #maxBytes: number;
  readonly #allowInsecureLocalhost: boolean;
  readonly #now: () => number;

  readonly #entries = new Map<string, JwksEntry>();
  readonly #inFlight = new Map<string, Promise<PublicJwk[]>>();
  readonly #issuerJwksUris = new Map<string, DiscoveredIssuerEntry>();
  readonly #issuerInFlight = new Map<string, Promise<string>>();

  constructor(options: JwksCacheOptions = {}) {
    this.#fetch = options.fetch ?? globalThis.fetch;
    this.#ttlMs = options.ttlMs ?? DEFAULT_JWKS_TTL_MS;
    this.#kidMissCooldownMs =
      options.kidMissCooldownMs ?? DEFAULT_JWKS_KID_MISS_COOLDOWN_MS;
    this.#timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
    this.#maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.#allowInsecureLocalhost = options.allowInsecureLocalhost === true;
    this.#now = options.now ?? (() => Date.now());
  }

  /** Fetches and caches public asymmetric JWKs from `jwksUri`. */
  async getKeys(
    jwksUri: string,
    options: { forceRefresh?: boolean } = {},
  ): Promise<PublicJwk[]> {
    const safeUrl = assertSafeUrl(jwksUri, {
      allowInsecureLocalhost: this.#allowInsecureLocalhost,
    }).toString();

    const nowMs = this.#now();
    const cached = this.#entries.get(safeUrl);
    const force = options.forceRefresh === true;

    if (cached && !force && nowMs < cached.expiresAtMs) {
      return cached.keys;
    }

    if (
      cached &&
      force &&
      nowMs - cached.fetchedAtMs < this.#kidMissCooldownMs
    ) {
      return cached.keys;
    }

    const existingPromise = this.#inFlight.get(safeUrl);
    if (existingPromise) {
      return existingPromise;
    }

    const fetchPromise = this.#fetchJwks(safeUrl).finally(() => {
      this.#inFlight.delete(safeUrl);
    });
    this.#inFlight.set(safeUrl, fetchPromise);
    return fetchPromise;
  }

  /**
   * Resolves JWKS for an issuer URL, using `jwksUri` when supplied or
   * discovering it via RFC 8414 / OIDC Discovery otherwise.
   */
  async getKeysForIssuer(
    issuerUrl: string,
    options: { jwksUri?: string; forceRefresh?: boolean } = {},
  ): Promise<PublicJwk[]> {
    if (options.jwksUri) {
      return this.getKeys(options.jwksUri, {
        forceRefresh: options.forceRefresh,
      });
    }

    const normalizedIssuer = normalizeIssuerUrl(issuerUrl, {
      allowInsecureLocalhost: this.#allowInsecureLocalhost,
    });

    const forceRefresh = options.forceRefresh === true;
    if (forceRefresh) {
      const nowMs = this.#now();
      const cached = this.#issuerJwksUris.get(normalizedIssuer);
      if (cached && nowMs < cached.expiresAtMs) {
        try {
          return await this.getKeys(cached.jwksUri, { forceRefresh: true });
        } catch (err) {
          if (
            !(
              err instanceof WagVerificationError &&
              err.code === "jwks_unavailable"
            )
          ) {
            throw err;
          }
        }
      }
    }

    const jwksUri = await this.#resolveIssuerJwksUri(
      normalizedIssuer,
      forceRefresh,
    );
    return this.getKeys(jwksUri, { forceRefresh });
  }

  async #resolveIssuerJwksUri(
    normalizedIssuer: string,
    forceRefresh: boolean,
  ): Promise<string> {
    const nowMs = this.#now();
    const cached = this.#issuerJwksUris.get(normalizedIssuer);

    if (cached && !forceRefresh && nowMs < cached.expiresAtMs) {
      return cached.jwksUri;
    }
    if (
      cached &&
      forceRefresh &&
      nowMs - cached.discoveredAtMs < this.#kidMissCooldownMs
    ) {
      return cached.jwksUri;
    }

    const existing = this.#issuerInFlight.get(normalizedIssuer);
    if (existing) {
      return existing;
    }

    const discoverPromise = discoverWagIssuer(normalizedIssuer, {
      fetch: this.#fetch,
      timeoutMs: this.#timeoutMs,
      maxBytes: this.#maxBytes,
      allowInsecureLocalhost: this.#allowInsecureLocalhost,
    })
      .then((res) => {
        const ts = this.#now();
        this.#issuerJwksUris.set(normalizedIssuer, {
          jwksUri: res.jwksUri,
          discoveredAtMs: ts,
          expiresAtMs: ts + this.#ttlMs,
        });
        return res.jwksUri;
      })
      .finally(() => {
        this.#issuerInFlight.delete(normalizedIssuer);
      });

    this.#issuerInFlight.set(normalizedIssuer, discoverPromise);
    return discoverPromise;
  }

  async #fetchJwks(safeUrl: string): Promise<PublicJwk[]> {
    let response: Response;
    try {
      response = await timedFetch(this.#fetch, safeUrl, this.#timeoutMs, {
        method: "GET",
        headers: { accept: "application/json" },
      });
    } catch (error) {
      throw new WagVerificationError(
        "jwks_unavailable",
        `Unable to fetch JWKS from ${safeUrl}`,
        { cause: error },
      );
    }

    if (response.status < 200 || response.status > 299) {
      throw new WagVerificationError(
        "jwks_unavailable",
        `JWKS endpoint returned HTTP ${response.status}`,
      );
    }

    const body = await readBoundedJsonResponse(response, {
      maxBytes: this.#maxBytes,
      unavailableCode: "jwks_unavailable",
      invalidCode: "jwks_invalid",
    });

    if (!isRecord(body) || !Array.isArray(body.keys)) {
      throw new WagVerificationError(
        "jwks_invalid",
        "JWKS document must be an object with a keys array",
      );
    }

    const keys = extractPublicJwks(body as { keys: readonly JsonWebKey[] });
    if (keys.length === 0) {
      throw new WagVerificationError(
        "jwks_invalid",
        "JWKS document contains no usable public asymmetric keys",
      );
    }

    const nowMs = this.#now();
    const ttlMs =
      parseCacheControlMaxAgeMs(response.headers.get("cache-control")) ??
      this.#ttlMs;

    this.#entries.set(safeUrl, {
      keys,
      fetchedAtMs: nowMs,
      expiresAtMs: nowMs + ttlMs,
    });

    return keys;
  }

  /** Clears a specific URI/issuer cache entry, or the entire cache if omitted. */
  clear(key?: string): void {
    if (key === undefined) {
      this.#entries.clear();
      this.#issuerJwksUris.clear();
      return;
    }
    this.#entries.delete(key);
    this.#issuerJwksUris.delete(key);
  }
}

/**
 * Discovers an OAuth 2.0 Protected Resource's RFC 9728 metadata document.
 *
 * Tries path-insertion (`${origin}/.well-known/oauth-protected-resource${path}`)
 * first when the resource URL includes a path, then falls back to root
 * (`${origin}/.well-known/oauth-protected-resource`).
 */
export async function discoverProtectedResource(
  resourceUrl: string,
  options: DiscoveryOptions = {},
): Promise<DiscoverProtectedResourceResult> {
  const parsed = assertSafeUrl(resourceUrl, options);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;

  const path =
    parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
  const normalizedResource = `${parsed.origin}${path}`;

  const candidates = [
    ...new Set([
      `${parsed.origin}/.well-known/oauth-protected-resource${path}`,
      `${parsed.origin}/.well-known/oauth-protected-resource`,
    ]),
  ];

  let lastError = "No protected resource metadata endpoint returned valid metadata";

  for (const metadataUrl of candidates) {
    let response: Response;
    try {
      response = await timedFetch(fetchImpl, metadataUrl, timeoutMs, {
        method: "GET",
        headers: { accept: "application/json" },
      });
    } catch (error) {
      lastError =
        error instanceof Error ? error.message : "Network error fetching PRM";
      continue;
    }

    if (response.status < 200 || response.status > 299) {
      lastError = `HTTP ${response.status} from ${metadataUrl}`;
      continue;
    }

    let body: unknown;
    try {
      body = await readBoundedJsonResponse(response, {
        maxBytes,
        unavailableCode: "discovery_failed",
        invalidCode: "discovery_failed",
      });
    } catch (error) {
      if (
        error instanceof WagVerificationError &&
        error.code === "response_too_large"
      ) {
        throw error;
      }
      lastError =
        error instanceof Error ? error.message : "Invalid PRM JSON response";
      continue;
    }

    if (!isRecord(body) || typeof body.resource !== "string") {
      lastError = `Invalid protected resource metadata at ${metadataUrl}`;
      continue;
    }

    const returnedResource = body.resource.replace(/\/+$/, "");
    if (
      returnedResource !== normalizedResource &&
      returnedResource !== parsed.origin
    ) {
      throw new WagVerificationError(
        "issuer_metadata_mismatch",
        `Protected resource metadata resource "${body.resource}" does not match "${normalizedResource}"`,
      );
    }

    return {
      resource: body.resource,
      metadataUrl,
      metadata: body as ProtectedResourceMetadata,
    };
  }

  throw new WagVerificationError(
    "discovery_failed",
    `Failed to discover protected resource metadata for "${normalizedResource}": ${lastError}`,
  );
}

export interface BuildProtectedResourceMetadataOptions {
  /** Canonical protected resource identifier URI (RFC 9728 §2). */
  resource: string;
  /** Authorization server issuer URL(s) trusted to mint tokens for this resource. */
  authorizationServers: readonly string[];
  /** Optional list of scopes supported by this resource. */
  scopesSupported?: readonly string[];
  /** Bearer presentation methods supported; defaults to `["header"]`. */
  bearerMethodsSupported?: readonly string[];
  /** Optional JWKS URI for resource-level keys. */
  jwksUri?: string;
  /** Optional human-readable resource name. */
  resourceName?: string;
  /** Optional documentation URL. */
  resourceDocumentation?: string;
  /** Optional extension metadata fields. */
  extra?: Record<string, unknown>;
}

/**
 * Builds a conformant RFC 9728 OAuth 2.0 Protected Resource Metadata document
 * suitable for serving at `/.well-known/oauth-protected-resource`.
 */
export function buildProtectedResourceMetadata(
  options: BuildProtectedResourceMetadataOptions,
): ProtectedResourceMetadata {
  const resource = options.resource.trim().replace(/\/+$/, "");
  if (resource.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "Protected resource identifier must be a non-empty URI",
    );
  }
  const authorizationServers = options.authorizationServers
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter((s) => s.length > 0);
  if (authorizationServers.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "At least one authorization server URL is required",
    );
  }

  return {
    ...(options.extra ?? {}),
    resource,
    authorization_servers: authorizationServers,
    bearer_methods_supported: [
      ...(options.bearerMethodsSupported ?? ["header"]),
    ],
    ...(options.scopesSupported && options.scopesSupported.length > 0
      ? { scopes_supported: [...options.scopesSupported] }
      : {}),
    ...(options.jwksUri ? { jwks_uri: options.jwksUri } : {}),
    ...(options.resourceName ? { resource_name: options.resourceName } : {}),
    ...(options.resourceDocumentation
      ? { resource_documentation: options.resourceDocumentation }
      : {}),
  };
}

export interface BuildWagAsMetadataOptions {
  /** Authorization server issuer URL (RFC 8414 §2). */
  issuer: string;
  /** OAuth 2.0 token endpoint URL. */
  tokenEndpoint?: string;
  /** Optional public JWKS URI. */
  jwksUri?: string;
  /**
   * RFC 8414 §2 REQUIRED `response_types_supported`. Defaults to `[]` for
   * headless / non-interactive WAG servers.
   */
  responseTypesSupported?: readonly string[];
  /** Supported grant types; defaults to `[WAG_GRANT_TYPE_JWT_BEARER]`. */
  grantTypesSupported?: readonly string[];
  /** Supported grant profiles; defaults to `[WAG_GRANT_PROFILE]`. */
  authorizationGrantProfilesSupported?: readonly string[];
  /** Token endpoint auth methods; defaults to `["none"]` (client-free WAG). */
  tokenEndpointAuthMethodsSupported?: readonly string[];
  /** Supported asymmetric signing algorithms; defaults to `SUPPORTED_WAG_ALGS`. */
  signingAlgValuesSupported?: readonly SupportedWagAlg[];
  /** Optional list of supported scopes. */
  scopesSupported?: readonly string[];
  /** Optional extension metadata fields. */
  extra?: Record<string, unknown>;
}

/**
 * Builds a conformant RFC 8414 Authorization Server Metadata document
 * advertising Workload Authorization Grant support (`WAG §8`).
 */
export function buildWagAsMetadata(
  options: BuildWagAsMetadataOptions,
): WagIssuerMetadata {
  const issuer = options.issuer.trim().replace(/\/+$/, "");
  if (issuer.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "Issuer URL must be a non-empty URI",
    );
  }

  const grantTypes = options.grantTypesSupported
    ? [...options.grantTypesSupported]
    : [WAG_GRANT_TYPE_JWT_BEARER];
  const grantProfiles = options.authorizationGrantProfilesSupported
    ? [...options.authorizationGrantProfilesSupported]
    : [WAG_GRANT_PROFILE];

  if (
    grantProfiles.includes(WAG_GRANT_PROFILE) &&
    !grantTypes.includes(WAG_GRANT_TYPE_JWT_BEARER)
  ) {
    throw new WagVerificationError(
      "invalid_request",
      'WAG §8 requires "urn:ietf:params:oauth:grant-type:jwt-bearer" in grant_types_supported when advertising "urn:ietf:params:oauth:grant-profile:wag"',
    );
  }

  return {
    ...(options.extra ?? {}),
    issuer,
    ...(options.tokenEndpoint ? { token_endpoint: options.tokenEndpoint } : {}),
    ...(options.jwksUri ? { jwks_uri: options.jwksUri } : {}),
    response_types_supported: [...(options.responseTypesSupported ?? [])],
    grant_types_supported: grantTypes,
    authorization_grant_profiles_supported: grantProfiles,
    token_endpoint_auth_methods_supported: [
      ...(options.tokenEndpointAuthMethodsSupported ?? ["none"]),
    ],
    signing_alg_values_supported: [
      ...(options.signingAlgValuesSupported ?? SUPPORTED_WAG_ALGS),
    ],
    ...(options.scopesSupported && options.scopesSupported.length > 0
      ? { scopes_supported: [...options.scopesSupported] }
      : {}),
  };
}
