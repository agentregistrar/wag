import { serve } from "@hono/node-server";
import {
  buildProtectedResourceMetadata,
  buildWagAsMetadata,
  createAccessTokenVerifier,
  createWagTokenEndpoint,
  generateWagKeyPair,
  signWagToken,
} from "@agentregistrar/wag";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { Hono } from "hono";
import { z } from "zod";

function parsePort(): number {
  const idx = process.argv.indexOf("--port");
  if (idx !== -1 && process.argv[idx + 1]) {
    const parsed = Number(process.argv[idx + 1]);
    if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
      return parsed;
    }
  }
  const envPort = process.env.PORT ? Number(process.env.PORT) : 3456;
  return Number.isInteger(envPort) && envPort > 0 ? envPort : 3456;
}

const port = parsePort();
const asIssuer = `http://127.0.0.1:${port}`;
const widpIssuer = `${asIssuer}/widp`;
const mcpResourceUrl = `${asIssuer}/mcp`;

// Simulated Workload Identity Provider (WIdP) keypair and WAG Authorization Server keypair.
const [widpKeyPair, asKeyPair] = await Promise.all([
  generateWagKeyPair("ES256"),
  generateWagKeyPair("ES256"),
]);

// WAG Authorization Server token endpoint (RFC 7523 jwt-bearer + single-use jti replay store + RFC 9068 at+jwt).
const tokenEndpoint = createWagTokenEndpoint({
  expectedAudience: [asIssuer, `${asIssuer}/`],
  providers: [
    {
      id: "demo-widp",
      issuer: widpIssuer,
      jwks: { keys: [widpKeyPair.publicJwk] },
      tenantClaimName: "tenant",
      tenantClaimValue: "org_demo",
    },
  ],
  allowedResources: [mcpResourceUrl],
  allowedScopes: ["mcp:tools"],
  allowInsecureLocalhost: true,
  accessTokenSigner: {
    issuer: asIssuer,
    key: asKeyPair.privateKey,
    alg: "ES256",
    kid: asKeyPair.kid,
    ttlSeconds: 300,
    defaultAudience: mcpResourceUrl,
  },
});

// MCP Resource Server verifier for RFC 9068 at+jwt Bearer tokens.
const mcpAuth = createAccessTokenVerifier({
  expectedIssuer: asIssuer,
  expectedAudience: mcpResourceUrl,
  jwks: { keys: [asKeyPair.publicJwk] },
  requiredScopes: ["mcp:tools"],
  resourceMetadataUrl: `${asIssuer}/.well-known/oauth-protected-resource`,
  allowInsecureLocalhost: true,
});

const mcpHandler = createMcpHandler((ctx) => {
  const server = new McpServer({
    name: "wag-wif-example-server",
    version: "1.0.0",
  });

  server.registerTool(
    "whoami",
    {
      description:
        "Returns the authenticated workload identity and granted scopes.",
      inputSchema: z.object({}),
    },
    async () => ({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            clientId: ctx.authInfo?.clientId,
            scopes: ctx.authInfo?.scopes,
            subject: ctx.authInfo?.extra?.subject,
            issuer: ctx.authInfo?.extra?.issuer,
          }),
        },
      ],
    }),
  );

  return server;
});

const app = new Hono();

// 1. Simulated WIdP endpoint that mints fresh single-use oauth-wag+jwt assertions.
app.post("/widp/assertion", async (c) => {
  const body = (await c.req.json().catch(() => ({}))) as {
    audience?: string;
    subject?: string;
    scope?: string;
  };
  const assertion = await signWagToken({
    issuer: widpIssuer,
    subject: body.subject ?? "spiffe://demo.example/mcp-workload",
    audience: body.audience ?? asIssuer,
    key: widpKeyPair.privateKey,
    alg: "ES256",
    kid: widpKeyPair.kid,
    scope: body.scope ?? "mcp:tools",
    tenant: "org_demo",
    ttlSeconds: 120,
    allowInsecureLocalhost: true,
  });
  return c.json({ assertion });
});

// 2. RFC 9728 Protected Resource Metadata (root + resource path suffix).
const prmHandler = (c: { json: (data: unknown) => Response }) =>
  c.json(
    buildProtectedResourceMetadata({
      resource: mcpResourceUrl,
      authorizationServers: [asIssuer],
      scopesSupported: ["mcp:tools"],
      resourceName: "WAG + MCP TypeScript SDK WIF Example",
    }),
  );

app.get("/.well-known/oauth-protected-resource", prmHandler);
app.get("/.well-known/oauth-protected-resource/mcp", prmHandler);

// 3. RFC 8414 Authorization Server Metadata + JWKS + RFC 7523 /oauth/token.
app.get("/.well-known/oauth-authorization-server", (c) =>
  c.json(
    buildWagAsMetadata({
      issuer: asIssuer,
      tokenEndpoint: `${asIssuer}/oauth/token`,
      jwksUri: `${asIssuer}/.well-known/jwks.json`,
      scopesSupported: ["mcp:tools"],
      // `@modelcontextprotocol/client` (PR #2572) currently validates AS metadata
      // with `OAuthMetadataSchema`, which requires `authorization_endpoint` even
      // for non-interactive `jwt-bearer` / WAG servers.
      extra: {
        authorization_endpoint: `${asIssuer}/oauth/authorize`,
      },
    }),
  ),
);

app.get("/.well-known/jwks.json", (c) =>
  c.json({ keys: [asKeyPair.publicJwk] }),
);

app.post("/oauth/token", (c) => tokenEndpoint.handle(c.req.raw));

// 4. Protected MCP endpoint.
app.all("/mcp", async (c) => {
  const auth = await mcpAuth.verifyRequest(c.req.raw);
  if (!auth.ok) {
    return auth.response;
  }

  return mcpHandler.fetch(c.req.raw, {
    authInfo: {
      token: auth.token,
      clientId: auth.accessToken.claims.client_id ?? auth.accessToken.subject,
      scopes: auth.accessToken.scopes,
      expiresAt: auth.accessToken.expiresAt,
      extra: {
        subject: auth.accessToken.subject,
        issuer: auth.accessToken.issuer,
      },
    },
  });
});

const server = serve(
  {
    fetch: app.fetch,
    port,
    hostname: "127.0.0.1",
  },
  () => {
    console.error(`[server] listening on ${mcpResourceUrl}`);
  },
);

function shutdown() {
  server.close(() => process.exit(0));
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
