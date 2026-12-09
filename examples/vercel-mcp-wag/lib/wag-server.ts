import {
  MemoryJtiReplayStore,
  buildProtectedResourceMetadata,
  buildWagAsMetadata,
  createAccessTokenVerifier,
  createWagTokenEndpoint,
  generateWagKeyPair,
  type AccessTokenActorClaim,
  type AccessTokenVerifier,
  type JtiReplayStore,
  type JwksCacheOptions,
  type PrivateJwk,
  type PublicJwk,
  type WagProviderRegistration,
  type WagTokenEndpoint,
} from "@agentregistrar/wag";
import type { AuthInfo } from "@modelcontextprotocol/server";
import {
  createMcpHandler,
  getPublicOrigin,
  metadataCorsOptionsRequestHandler,
  withMcpAuth,
} from "mcp-handler";
import { z } from "zod";

export interface WagServerEnv {
  PUBLIC_ORIGIN?: string;
  AS_SIGNING_PRIVATE_JWK?: string;
  WAG_PROVIDERS_JSON?: string;
}

export interface AsKeyPair {
  privateJwk: PrivateJwk;
  publicJwk: PublicJwk;
  kid: string;
}

export interface CreateVercelWagOptions {
  /** Override environment variables (defaults to `process.env`). */
  env?: WagServerEnv;
  /** Override the Authorization Server signing keypair (useful for tests). */
  asKeyPair?: AsKeyPair;
  /** Override trusted Workload Identity Provider registrations. */
  providers?: WagProviderRegistration[];
  /** Override the single-use `jti` replay store (pass `null` to disable). */
  replayStore?: JtiReplayStore | null;
  /** Optional JWKS cache options passed to `createWagTokenEndpoint`. */
  jwksCacheOptions?: JwksCacheOptions;
}

export interface VercelWagHandlers {
  handleIndex: (req: Request) => Promise<Response>;
  handleProtectedResourceMetadata: (req: Request) => Promise<Response>;
  handleAuthorizationServerMetadata: (req: Request) => Promise<Response>;
  handleJwks: (req: Request) => Promise<Response>;
  handleCorsOptions: () => Response;
  handleTokenEndpoint: (req: Request) => Promise<Response>;
  handleMcp: (req: Request) => Promise<Response>;
}

const SCOPES_SUPPORTED = ["mcp:tools:read", "mcp:tools:execute"] as const;

const METADATA_CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

let cachedEphemeralKeyPair: AsKeyPair | null = null;
let warnedEphemeralKey = false;
let cachedEnvKeySource: string | null = null;
let cachedEnvKeyPair: AsKeyPair | null = null;

function toPublicJwk(privateJwk: PrivateJwk): PublicJwk {
  const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, oth: _oth, ...pub } =
    privateJwk as PrivateJwk & Record<string, unknown>;
  return pub as unknown as PublicJwk;
}

function readEnv(override?: WagServerEnv): WagServerEnv {
  if (override) {
    return override;
  }
  return {
    PUBLIC_ORIGIN: process.env.PUBLIC_ORIGIN,
    AS_SIGNING_PRIVATE_JWK: process.env.AS_SIGNING_PRIVATE_JWK,
    WAG_PROVIDERS_JSON: process.env.WAG_PROVIDERS_JSON,
  };
}

async function getAsKeyPair(
  env: WagServerEnv,
  options: CreateVercelWagOptions,
): Promise<AsKeyPair> {
  if (options.asKeyPair) {
    return options.asKeyPair;
  }

  const secret = env.AS_SIGNING_PRIVATE_JWK?.trim();
  if (secret) {
    if (cachedEnvKeyPair && cachedEnvKeySource === secret) {
      return cachedEnvKeyPair;
    }
    const privateJwk = JSON.parse(secret) as PrivateJwk;
    const kid = privateJwk.kid ?? "as-default";
    const keyPair: AsKeyPair = {
      privateJwk: { ...privateJwk, kid },
      publicJwk: { ...toPublicJwk(privateJwk), kid },
      kid,
    };
    cachedEnvKeySource = secret;
    cachedEnvKeyPair = keyPair;
    return keyPair;
  }

  if (!cachedEphemeralKeyPair) {
    if (!warnedEphemeralKey) {
      warnedEphemeralKey = true;
      console.warn(
        "[vercel-mcp-wag] AS_SIGNING_PRIVATE_JWK is not set; generating an ephemeral ES256 keypair. Set AS_SIGNING_PRIVATE_JWK in production.",
      );
    }
    const generated = await generateWagKeyPair("ES256");
    cachedEphemeralKeyPair = {
      privateJwk: generated.privateJwk,
      publicJwk: generated.publicJwk,
      kid: generated.kid,
    };
  }
  return cachedEphemeralKeyPair;
}

function resolveProviders(
  env: WagServerEnv,
  options: CreateVercelWagOptions,
): WagProviderRegistration[] {
  if (options.providers) {
    return options.providers;
  }
  const raw = env.WAG_PROVIDERS_JSON?.trim();
  if (!raw) {
    return [];
  }
  const parsed = JSON.parse(raw) as unknown;
  if (!Array.isArray(parsed)) {
    throw new Error("WAG_PROVIDERS_JSON must be a JSON array");
  }
  return parsed as WagProviderRegistration[];
}

function resolveOrigin(request: Request, env: WagServerEnv): string {
  const configured = env.PUBLIC_ORIGIN?.trim();
  if (configured) {
    return configured.replace(/\/+$/, "");
  }
  return getPublicOrigin(request);
}

export function createVercelWagHandlers(
  options: CreateVercelWagOptions = {},
): VercelWagHandlers {
  const sharedReplayStore: JtiReplayStore | null =
    options.replayStore === undefined
      ? new MemoryJtiReplayStore()
      : options.replayStore;

  const tokenEndpoints = new Map<string, WagTokenEndpoint>();
  const accessVerifiers = new Map<string, AccessTokenVerifier>();

  function getOrCreateTokenEndpoint(
    origin: string,
    asKeyPair: AsKeyPair,
    providers: WagProviderRegistration[],
  ): WagTokenEndpoint {
    const cacheKey = `${origin}|${asKeyPair.kid}|${JSON.stringify(providers)}`;
    let endpoint = tokenEndpoints.get(cacheKey);
    if (!endpoint) {
      endpoint = createWagTokenEndpoint({
        expectedAudience: origin,
        providers,
        allowedResources: [`${origin}/api/mcp`],
        requireResource: true,
        allowedScopes: [...SCOPES_SUPPORTED],
        replayStore: sharedReplayStore,
        jwksCacheOptions: options.jwksCacheOptions,
        accessTokenSigner: {
          issuer: origin,
          key: asKeyPair.privateJwk,
          alg: asKeyPair.privateJwk.alg ?? "ES256",
          kid: asKeyPair.kid,
          ttlSeconds: 300,
        },
      });
      tokenEndpoints.set(cacheKey, endpoint);
    }
    return endpoint;
  }

  function getOrCreateAccessVerifier(
    origin: string,
    asKeyPair: AsKeyPair,
  ): AccessTokenVerifier {
    const cacheKey = `${origin}|${asKeyPair.kid}`;
    let verifier = accessVerifiers.get(cacheKey);
    if (!verifier) {
      // Omit `requiredScopes` here so `withMcpAuth` can enforce scopes and
      // emit RFC 9728 `403 insufficient_scope` challenges when needed.
      verifier = createAccessTokenVerifier({
        expectedIssuer: origin,
        expectedAudience: `${origin}/api/mcp`,
        jwks: { keys: [asKeyPair.publicJwk] },
      });
      accessVerifiers.set(cacheKey, verifier);
    }
    return verifier;
  }

  const baseMcpHandler = createMcpHandler(
    (server) => {
      server.registerTool(
        "whoami",
        {
          description:
            "Returns the verified workload identity and scopes from the RFC 9068 access token.",
          inputSchema: z.object({}),
        },
        async (_args, ctx) => {
          const authInfo = ctx.http?.authInfo;
          const extra = authInfo?.extra as
            | {
                sub?: string;
                issuer?: string;
                actor?: AccessTokenActorClaim;
              }
            | undefined;

          return {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    sub: extra?.sub ?? null,
                    issuer: extra?.issuer ?? null,
                    scopes: authInfo?.scopes ?? [],
                    actor: extra?.actor ?? null,
                    clientId: authInfo?.clientId ?? null,
                  },
                  null,
                  2,
                ),
              },
            ],
          };
        },
      );

      server.registerTool(
        "add",
        {
          description: "Adds two numbers.",
          inputSchema: z.object({
            a: z.number(),
            b: z.number(),
          }),
        },
        async ({ a, b }) => ({
          content: [{ type: "text", text: String(a + b) }],
        }),
      );

      server.registerTool(
        "restricted_action",
        {
          description:
            "Performs a privileged action; requires the `mcp:tools:execute` scope.",
          inputSchema: z.object({
            action: z.string().min(1),
          }),
        },
        async ({ action }, ctx) => {
          const authInfo = ctx.http?.authInfo;
          const scopes = authInfo?.scopes ?? [];
          if (!scopes.includes("mcp:tools:execute")) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: "Insufficient scope: requires mcp:tools:execute",
                },
              ],
            };
          }
          const sub = (authInfo?.extra as { sub?: string } | undefined)?.sub;
          return {
            content: [
              {
                type: "text",
                text: `Executed "${action}" for workload ${sub ?? "unknown"}`,
              },
            ],
          };
        },
      );
    },
    {
      serverInfo: {
        name: "vercel-mcp-wag",
        version: "0.1.0",
      },
      telemetry: false,
    },
  );

  const authMcpHandler = withMcpAuth(
    baseMcpHandler,
    async (req: Request, bearerToken?: string): Promise<AuthInfo | undefined> => {
      if (!bearerToken) {
        return undefined;
      }
      const env = readEnv(options.env);
      const origin = resolveOrigin(req, env);
      const asKeyPair = await getAsKeyPair(env, options);
      const verifier = getOrCreateAccessVerifier(origin, asKeyPair);

      try {
        const verified = await verifier.verify(bearerToken);
        return {
          token: bearerToken,
          clientId: verified.claims.client_id ?? verified.subject,
          scopes: verified.scopes,
          expiresAt: verified.expiresAt,
          extra: {
            sub: verified.subject,
            issuer: verified.issuer,
            actor: verified.claims.act,
          },
        };
      } catch {
        return undefined;
      }
    },
    {
      required: true,
      requiredScopes: ["mcp:tools:read"],
      resourceMetadataPath: "/.well-known/oauth-protected-resource",
      resourceUrl: options.env?.PUBLIC_ORIGIN?.trim()
        ? options.env.PUBLIC_ORIGIN.trim().replace(/\/+$/, "")
        : undefined,
    },
  );

  const handleCorsOptions = metadataCorsOptionsRequestHandler();

  return {
    async handleIndex(req: Request): Promise<Response> {
      const origin = resolveOrigin(req, readEnv(options.env));
      return Response.json({
        name: "vercel-mcp-wag",
        description:
          "Next.js App Router MCP server (mcp-handler) authenticated with IETF Workload Authorization Grant (WAG).",
        endpoints: {
          protectedResourceMetadata: `${origin}/.well-known/oauth-protected-resource`,
          authorizationServerMetadata: `${origin}/.well-known/oauth-authorization-server`,
          jwks: `${origin}/.well-known/jwks.json`,
          tokenEndpoint: `${origin}/oauth/token`,
          mcpEndpoint: `${origin}/api/mcp`,
        },
      });
    },

    async handleProtectedResourceMetadata(req: Request): Promise<Response> {
      const origin = resolveOrigin(req, readEnv(options.env));
      return Response.json(
        buildProtectedResourceMetadata({
          resource: `${origin}/api/mcp`,
          authorizationServers: [origin],
          scopesSupported: [...SCOPES_SUPPORTED],
        }),
        { headers: METADATA_CORS_HEADERS },
      );
    },

    async handleAuthorizationServerMetadata(req: Request): Promise<Response> {
      const origin = resolveOrigin(req, readEnv(options.env));
      return Response.json(
        buildWagAsMetadata({
          issuer: origin,
          tokenEndpoint: `${origin}/oauth/token`,
          jwksUri: `${origin}/.well-known/jwks.json`,
          scopesSupported: [...SCOPES_SUPPORTED],
        }),
        { headers: METADATA_CORS_HEADERS },
      );
    },

    async handleJwks(_req: Request): Promise<Response> {
      const env = readEnv(options.env);
      const asKeyPair = await getAsKeyPair(env, options);
      return Response.json(
        { keys: [asKeyPair.publicJwk] },
        {
          headers: {
            ...METADATA_CORS_HEADERS,
            "Cache-Control": "public, max-age=300",
          },
        },
      );
    },

    handleCorsOptions,

    async handleTokenEndpoint(req: Request): Promise<Response> {
      const env = readEnv(options.env);
      const origin = resolveOrigin(req, env);
      let providers: WagProviderRegistration[];
      try {
        providers = resolveProviders(env, options);
      } catch (err) {
        return Response.json(
          {
            error: "server_error",
            error_description:
              err instanceof Error ? err.message : "Invalid WAG_PROVIDERS_JSON",
          },
          { status: 500 },
        );
      }

      if (providers.length === 0) {
        return Response.json(
          {
            error: "server_error",
            error_description:
              "No trusted Workload Identity Providers configured (set WAG_PROVIDERS_JSON).",
          },
          { status: 503 },
        );
      }

      const asKeyPair = await getAsKeyPair(env, options);
      const endpoint = getOrCreateTokenEndpoint(origin, asKeyPair, providers);
      return endpoint.handle(req);
    },

    async handleMcp(req: Request): Promise<Response> {
      return authMcpHandler(req);
    },
  };
}

let defaultHandlers: VercelWagHandlers | null = null;

export function getDefaultHandlers(): VercelWagHandlers {
  if (!defaultHandlers) {
    defaultHandlers = createVercelWagHandlers();
  }
  return defaultHandlers;
}
