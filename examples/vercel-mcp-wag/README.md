# Remote MCP Server on Vercel (Next.js + `mcp-handler`) with WAG (`@agentregistrar/wag`)

A stateless, non-interactive remote [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server built with Next.js App Router and Vercel's [`mcp-handler`](https://github.com/vercel-labs/mcp-handler) v2 (`createMcpHandler` + `withMcpAuth`), authenticated with the **IETF Workload Authorization Grant (WAG)** (`draft-carleton-workload-authz-grant-02`) via [`@agentregistrar/wag`](https://www.npmjs.com/package/@agentregistrar/wag).

No browser redirects, no client secrets, and pure WebCrypto (`crypto.subtle`) — compatible with Vercel Serverless & Edge Functions.

## Architecture

```text
Workload IdP ──► WAG Assertion (typ: oauth-wag+jwt)
                    │
                    ▼  POST /oauth/token (RFC 7523 jwt-bearer + RFC 8707 resource)
             Next.js App Router (Authorization Server)
                    │
                    ▼  Access Token (RFC 9068 at+jwt)
             Next.js App Router (/api/mcp via mcp-handler createMcpHandler + withMcpAuth)
```

### Exposed Endpoints

| Endpoint | Standard | Purpose |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 | Protected Resource Metadata pointing clients to the AS and scopes |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 | Authorization Server Metadata (`token_endpoint`, `jwks_uri`, WAG grant support) |
| `GET /.well-known/jwks.json` | RFC 7517 | Public JWKS for verifying minted `at+jwt` access tokens |
| `POST /oauth/token` | RFC 7523 / WAG | Verifies `oauth-wag+jwt` assertions (signature, `aud`, `jti` replay, tenant) and mints `at+jwt` |
| `GET / POST / DELETE /api/mcp` | MCP Streamable HTTP | Verifies `at+jwt` Bearer token via `withMcpAuth` and exposes `whoami`, `add`, and `restricted_action` tools |

## Quick Start

### Local Development

1. Install dependencies:

```bash
pnpm install
```

2. Generate an ES256 signing keypair for the Authorization Server and configure `.env.local`:

```bash
cp .env.example .env.local
echo "AS_SIGNING_PRIVATE_JWK='$(pnpm --silent keygen)'" >> .env.local
```

Edit `WAG_PROVIDERS_JSON` in `.env.local` with your trusted Workload Identity Provider(s) (and `tenantClaimName`/`tenantClaimValue` for shared multi-tenant issuers).

3. Run the integration tests:

```bash
pnpm test
```

4. Start the local Next.js server:

```bash
pnpm dev
```

## Production Deployment on Vercel

Set your environment variables in Vercel:

```bash
pnpm --silent keygen | vercel env add AS_SIGNING_PRIVATE_JWK production
vercel env add WAG_PROVIDERS_JSON production
vercel env add PUBLIC_ORIGIN production # e.g. https://vercel-mcp-wag.vercel.app
```

Deploy:

```bash
vercel deploy --prod
```

> **Multi-instance `jti` replay protection:** By default, `createVercelWagHandlers()` uses `MemoryJtiReplayStore`, which is scoped to a single serverless function instance. For strict single-use `jti` enforcement across all Vercel instances in production, pass a shared `JtiReplayStore` (for example, backed by Upstash Redis or Vercel KV) to `createVercelWagHandlers({ replayStore })`.

## Headless Agent Client Example

An agent with a WAG assertion from a trusted Workload Identity Provider can discover and call `/api/mcp` without human interaction:

```ts
import {
  discoverProtectedResource,
  discoverWagIssuer,
  exchangeWagGrant,
} from "@agentregistrar/wag";

const mcpUrl = "https://vercel-mcp-wag.vercel.app/api/mcp";

// 1. Discover AS from Protected Resource Metadata (RFC 9728)
const { metadata: prm } = await discoverProtectedResource(mcpUrl);
const { metadata: asMeta } = await discoverWagIssuer(prm.authorization_servers[0]);

// 2. Exchange WAG assertion for an RFC 9068 at+jwt access token
const token = await exchangeWagGrant({
  tokenEndpoint: asMeta.token_endpoint!,
  assertion: wagAssertionJwt,
  resource: mcpUrl,
  scopes: ["mcp:tools:read", "mcp:tools:execute"],
});

// 3. Call /api/mcp with the Bearer access token
const res = await fetch(mcpUrl, {
  method: "POST",
  headers: {
    authorization: `Bearer ${token.access_token}`,
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "whoami", arguments: {} },
  }),
});
```
