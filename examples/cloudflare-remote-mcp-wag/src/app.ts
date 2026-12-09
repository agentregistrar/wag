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
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler, getMcpAuthContext } from "agents/mcp/server";
import { Hono } from "hono";
import { z } from "zod";

export interface Env {
  PUBLIC_ORIGIN?: string;
  AS_SIGNING_PRIVATE_JWK?: string;
  WAG_PROVIDERS_JSON?: string;
}

export interface McpAuthProps {
  [key: string]: unknown;
  sub: string;
  issuer: string;
  scopes: string[];
  actor?: AccessTokenActorClaim;
  clientId?: string;
}

export interface AsKeyPair {
  privateJwk: PrivateJwk;
  publicJwk: PublicJwk;
  kid: string;
}

export interface CreateAppOptions {
  /** Override the Authorization Server signing keypair (useful for tests). */
  asKeyPair?: AsKeyPair;
  /** Override trusted Workload Identity Provider registrations. */
  providers?: WagProviderRegistration[];
  /** Override the single-use `jti` replay store (pass `null` to disable). */
  replayStore?: JtiReplayStore | null;
  /** Optional JWKS cache options passed to `createWagTokenEndpoint`. */
  jwksCacheOptions?: JwksCacheOptions;
}

const SCOPES_SUPPORTED = ["mcp:tools:read", "mcp:tools:execute"] as const;

let cachedEphemeralKeyPair: AsKeyPair | null = null;
let warnedEphemeralKey = false;
let cachedEnvKeySource: string | null = null;
let cachedEnvKeyPair: AsKeyPair | null = null;

function toPublicJwk(privateJwk: PrivateJwk): PublicJwk {
  const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, oth: _oth, ...pub } =
    privateJwk as PrivateJwk & Record<string, unknown>;
  return pub as unknown as PublicJwk;
}

async function getAsKeyPair(
  env: Env | undefined,
  options: CreateAppOptions,
): Promise<AsKeyPair> {
  if (options.asKeyPair) {
    return options.asKeyPair;
  }

  const secret = env?.AS_SIGNING_PRIVATE_JWK?.trim();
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
        "[remote-mcp-wag] AS_SIGNING_PRIVATE_JWK is not set; generating an ephemeral ES256 keypair. Set AS_SIGNING_PRIVATE_JWK in production.",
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
  env: Env | undefined,
  options: CreateAppOptions,
): WagProviderRegistration[] {
  if (options.providers) {
    return options.providers;
  }
  const raw = env?.WAG_PROVIDERS_JSON?.trim();
  if (!raw) {
    return [];
  }
  const parsed = JSON.parse(raw) as unknown;
  if (!Array.isArray(parsed)) {
    throw new Error("WAG_PROVIDERS_JSON must be a JSON array");
  }
  return parsed as WagProviderRegistration[];
}

function resolveOrigin(request: Request, env: Env | undefined): string {
  const configured = env?.PUBLIC_ORIGIN?.trim();
  if (configured) {
    return configured.replace(/\/+$/, "");
  }
  return new URL(request.url).origin;
}

function createMcpServer(): McpServer {
  const server = new McpServer({
    name: "remote-mcp-wag",
    version: "0.1.0",
  });

  server.registerTool(
    "whoami",
    {
      description:
        "Returns the verified workload identity and scopes from the RFC 9068 access token.",
      inputSchema: z.object({}),
    },
    async () => {
      const props = getMcpAuthContext()?.props as McpAuthProps | undefined;
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                sub: props?.sub ?? null,
                issuer: props?.issuer ?? null,
                scopes: props?.scopes ?? [],
                actor: props?.actor ?? null,
                clientId: props?.clientId ?? null,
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
    async ({ action }) => {
      const props = getMcpAuthContext()?.props as McpAuthProps | undefined;
      const scopes = props?.scopes ?? [];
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
      return {
        content: [
          {
            type: "text",
            text: `Executed "${action}" for workload ${props?.sub ?? "unknown"}`,
          },
        ],
      };
    },
  );

  return server;
}

const noopExecutionCtx = {
  waitUntil() {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

export function createApp(options: CreateAppOptions = {}) {
  const app = new Hono<{ Bindings: Env }>();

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
        allowedResources: [`${origin}/mcp`],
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
      verifier = createAccessTokenVerifier({
        expectedIssuer: origin,
        expectedAudience: `${origin}/mcp`,
        jwks: { keys: [asKeyPair.publicJwk] },
        requiredScopes: ["mcp:tools:read"],
        resourceMetadataUrl: `${origin}/.well-known/oauth-protected-resource`,
      });
      accessVerifiers.set(cacheKey, verifier);
    }
    return verifier;
  }

  app.get("/", (c) => {
    const origin = resolveOrigin(c.req.raw, c.env);
    return c.json({
      name: "remote-mcp-wag",
      description:
        "Stateless Cloudflare Worker MCP server authenticated with IETF Workload Authorization Grant (WAG).",
      endpoints: {
        protectedResourceMetadata: `${origin}/.well-known/oauth-protected-resource`,
        authorizationServerMetadata: `${origin}/.well-known/oauth-authorization-server`,
        jwks: `${origin}/.well-known/jwks.json`,
        tokenEndpoint: `${origin}/oauth/token`,
        mcpEndpoint: `${origin}/mcp`,
      },
    });
  });

  app.get("/.well-known/oauth-protected-resource", (c) => {
    const origin = resolveOrigin(c.req.raw, c.env);
    return c.json(
      buildProtectedResourceMetadata({
        resource: `${origin}/mcp`,
        authorizationServers: [origin],
        scopesSupported: [...SCOPES_SUPPORTED],
      }),
    );
  });

  app.get("/.well-known/oauth-authorization-server", (c) => {
    const origin = resolveOrigin(c.req.raw, c.env);
    return c.json(
      buildWagAsMetadata({
        issuer: origin,
        tokenEndpoint: `${origin}/oauth/token`,
        jwksUri: `${origin}/.well-known/jwks.json`,
        scopesSupported: [...SCOPES_SUPPORTED],
      }),
    );
  });

  app.get("/.well-known/jwks.json", async (c) => {
    const asKeyPair = await getAsKeyPair(c.env, options);
    return c.json(
      { keys: [asKeyPair.publicJwk] },
      200,
      { "Cache-Control": "public, max-age=300" },
    );
  });

  app.post("/oauth/token", async (c) => {
    const origin = resolveOrigin(c.req.raw, c.env);
    let providers: WagProviderRegistration[];
    try {
      providers = resolveProviders(c.env, options);
    } catch (err) {
      return c.json(
        {
          error: "server_error",
          error_description:
            err instanceof Error ? err.message : "Invalid WAG_PROVIDERS_JSON",
        },
        500,
      );
    }

    if (providers.length === 0) {
      return c.json(
        {
          error: "server_error",
          error_description:
            "No trusted Workload Identity Providers configured (set WAG_PROVIDERS_JSON).",
        },
        503,
      );
    }

    const asKeyPair = await getAsKeyPair(c.env, options);
    const endpoint = getOrCreateTokenEndpoint(origin, asKeyPair, providers);
    return endpoint.handle(c.req.raw);
  });

  app.all("/mcp", async (c) => {
    const origin = resolveOrigin(c.req.raw, c.env);
    const asKeyPair = await getAsKeyPair(c.env, options);
    const verifier = getOrCreateAccessVerifier(origin, asKeyPair);

    const auth = await verifier.verifyRequest(c.req.raw);
    if (!auth.ok) {
      return auth.response;
    }

    const props: McpAuthProps = {
      sub: auth.accessToken.subject,
      issuer: auth.accessToken.issuer,
      scopes: auth.accessToken.scopes,
      actor: auth.accessToken.claims.act,
      clientId: auth.accessToken.claims.client_id,
    };

    let executionCtx: ExecutionContext;
    try {
      executionCtx = c.executionCtx as unknown as ExecutionContext;
    } catch {
      executionCtx = noopExecutionCtx;
    }

    const handler = createMcpHandler(createMcpServer, {
      authContext: { props },
    });

    return handler(c.req.raw, c.env, executionCtx);
  });

  return app;
}
