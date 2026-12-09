# Remote MCP Server on Cloudflare Workers with WAG (`@agentregistrar/wag`)

A stateless, non-interactive remote [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server running on Cloudflare Workers (`@modelcontextprotocol/server` v2, `agents` `createMcpHandler`, Hono, and Wrangler), authenticated with the **IETF Workload Authorization Grant (WAG)** (`draft-carleton-workload-authz-grant-02`) via [`@agentregistrar/wag`](https://www.npmjs.com/package/@agentregistrar/wag).

No browser redirects, no client secrets, and pure WebCrypto (`crypto.subtle`) — native to Cloudflare Workers.

## Architecture

```text
Workload IdP ──► WAG Assertion (typ: oauth-wag+jwt)
                    │
                    ▼  POST /oauth/token (RFC 7523 jwt-bearer + RFC 8707 resource)
             Cloudflare Worker (Authorization Server)
                    │
                    ▼  Access Token (RFC 9068 at+jwt)
             Cloudflare Worker (/mcp via createMcpHandler)
```

### Exposed Endpoints

| Endpoint | Standard | Purpose |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 | Protected Resource Metadata pointing clients to the AS and scopes |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 | Authorization Server Metadata (`token_endpoint`, `jwks_uri`, WAG grant support) |
| `GET /.well-known/jwks.json` | RFC 7517 | Public JWKS for verifying minted `at+jwt` access tokens |
| `POST /oauth/token` | RFC 7523 / WAG | Verifies `oauth-wag+jwt` assertions (signature, `aud`, `jti` replay, tenant) and mints `at+jwt` |
| `ALL /mcp` | MCP Streamable HTTP | Verifies `at+jwt` Bearer token and exposes `whoami`, `add`, and `restricted_action` tools |

## Quick Start

### Scaffold with Create Cloudflare

```bash
npm create cloudflare@latest -- my-mcp-server --template=agentregistrar/wag/examples/cloudflare-remote-mcp-wag
cd my-mcp-server
```

### Local Development

1. Install dependencies:

```bash
pnpm install
```

2. Generate an ES256 signing keypair for the Authorization Server and configure `.dev.vars`:

```bash
cp .dev.vars.example .dev.vars
echo "AS_SIGNING_PRIVATE_JWK='$(pnpm --silent keygen)'" >> .dev.vars
```

Edit `WAG_PROVIDERS_JSON` in `.dev.vars` with your trusted Workload Identity Provider(s) (and `tenantClaimName`/`tenantClaimValue` for shared multi-tenant issuers).

3. Run the integration tests:

```bash
pnpm test
```

4. Start the local Worker:

```bash
pnpm dev
```

## Production Deployment

Set your Worker secrets via Wrangler:

```bash
pnpm --silent keygen | wrangler secret put AS_SIGNING_PRIVATE_JWK
wrangler secret put WAG_PROVIDERS_JSON
wrangler secret put PUBLIC_ORIGIN # e.g. https://remote-mcp-wag.<subdomain>.workers.dev
```

Deploy:

```bash
pnpm deploy
```

> **Multi-isolate `jti` replay protection:** By default, `createApp()` uses `MemoryJtiReplayStore`, which is scoped to a single Worker isolate. For strict single-use `jti` enforcement across all Cloudflare edge isolates in production, pass a Durable Object-backed `JtiReplayStore` implementation to `createApp({ replayStore })`.

## Headless Agent Client Example

An agent with a WAG assertion from a trusted Workload Identity Provider can discover and call `/mcp` without human interaction:

```ts
import {
  discoverProtectedResource,
  discoverWagIssuer,
  exchangeWagGrant,
} from "@agentregistrar/wag";

const mcpUrl = "https://remote-mcp-wag.<your-subdomain>.workers.dev/mcp";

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

// 3. Call /mcp with the Bearer access token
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
