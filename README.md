# `@agentregistrar/wag`

Zero-dependency, pure-WebCrypto TypeScript library for **Workload Authorization Grant (WAG)** (`draft-carleton-workload-authz-grant-02` & MCP `ext-auth`).

Works with **any** WAG issuer — Anthropic Claude Managed Agents, Claude Tag, Agent Registrar, Defakto, Okta, or a custom OIDC/RFC 8414 issuer — across **Node.js 20+**, **Cloudflare Workers**, **Deno**, **Bun**, and **Vercel Edge**.

## Features

- **Zero runtime dependencies** — pure WebCrypto (`crypto.subtle`) and standard Fetch APIs.
- **Multi-algorithm asymmetric JWS verification** — `ES256`, `ES384`, `RS256`, `PS256`, `EdDSA`. Strictly rejects `alg: "none"`, `HS*`, embedded key headers (`jwk`, `jku`, `x5u`, `x5c`), and private keys in JWKS.
- **Full spec compliance** — RFC 7515 §4.1.9 normalized `typ` (`oauth-wag+jwt` and `application/oauth-wag+jwt`), `claude_tag` profile, single-string or 1-element array `aud`, bounded clock skew & max TTL (`<= 900s`), tenant claim / `subjectPrefix` / `aud_tenant` binding.
- **Hardened Discovery & JWKS cache** — RFC 8414 path-insertion + path-appended + OIDC Discovery, built-in SSRF protection (blocks loopback, RFC 1918, link-local, cloud metadata IPv4/IPv6), 256 KiB response size cap, `kid`-miss refresh cooldown, and single-flight request coalescing.
- **Replay protection** — pluggable `JtiReplayStore` interface plus bounded, self-pruning `MemoryJtiReplayStore`.
- **OAuth 2.0 exchange helpers** — client-free RFC 7523 `jwt-bearer` (`exchangeWagGrant`), RFC 8693 `token-exchange` including 1-step transitive WAG -> WAG (`exchangeTokenForWag`), RFC 9728 Protected Resource Metadata, and RFC 8414 AS Metadata builders.
- **Gateway access token verifier** — `verifyGatewayAccessToken` for `ar-gw-access+jwt` with mandatory `expectedAudience` and `expectedOrgId`.

## Install

```bash
npm install @agentregistrar/wag
```

```bash
pnpm add @agentregistrar/wag
```

## 5-Line Quickstarts

### Hono

```ts
import { Hono } from "hono";
import { createWagVerifier } from "@agentregistrar/wag";

const wag = createWagVerifier({
  expectedIssuer: "https://agentregistrar.dev/issuers/org_123",
  expectedAudience: "https://mcp.example.com",
  resourceMetadataUrl: "https://mcp.example.com/.well-known/oauth-protected-resource",
});

const app = new Hono();
app.use("/mcp/*", async (c, next) => {
  const res = await wag.verifyRequest(c.req.raw);
  if (!res.ok) return res.response;
  c.set("agent", res.assertion);
  await next();
});
```

### Cloudflare Workers

```ts
import { createWagVerifier } from "@agentregistrar/wag";

const wag = createWagVerifier({
  expectedIssuer: "https://identity.anthropic.com/agents",
  expectedAudience: "https://api.example.com",
  profile: "claude_tag",
  tenantClaimName: "tenant",
  tenantClaimValue: "org_01HXYZ",
});

export default {
  async fetch(request: Request): Promise<Response> {
    const verified = await wag.verifyRequest(request);
    if (!verified.ok) return verified.response;
    return Response.json({ agent: verified.assertion.subject, scopes: verified.assertion.scopes });
  },
};
```

### Express

```ts
import express from "express";
import { createWagVerifier } from "@agentregistrar/wag";

const wag = createWagVerifier({
  expectedIssuer: "https://agentregistrar.dev/issuers/org_123",
  expectedAudience: "https://api.example.com",
});

const app = express();
app.use(async (req, res, next) => {
  const result = await wag.verifyRequest(req);
  if (!result.ok) {
    res.status(result.status).json(result.error.toOAuthErrorBody());
    return;
  }
  (req as typeof req & { agent?: unknown }).agent = result.assertion;
  next();
});
```

### `@modelcontextprotocol/sdk` (MCP Server + RFC 9728 Metadata)

```ts
import {
  buildProtectedResourceMetadata,
  createWagVerifier,
} from "@agentregistrar/wag";

const prm = buildProtectedResourceMetadata({
  resource: "https://mcp.example.com/mcp",
  authorizationServers: ["https://auth.example.com"],
  scopesSupported: ["tools:read", "tools:execute"],
});

const wag = createWagVerifier({
  expectedIssuer: "https://auth.example.com",
  expectedAudience: "https://mcp.example.com/mcp",
  requiredScopes: ["tools:read"],
  resourceMetadataUrl: "https://mcp.example.com/.well-known/oauth-protected-resource",
});

// Serve `prm` at GET /.well-known/oauth-protected-resource and call
// `await wag.verifyRequest(request)` before passing the request to your MCP transport.
```

## Token Exchange Helpers

### Client-Free RFC 7523 `jwt-bearer` Exchange

```ts
import { exchangeWagGrant } from "@agentregistrar/wag";

const token = await exchangeWagGrant({
  tokenEndpoint: "https://auth.example.com/oauth/token",
  assertion: wagJwt,
  resource: "https://mcp.example.com/mcp",
  scope: ["metrics:read", "logs:read"],
});
```

### RFC 8693 `token-exchange` (Access Token -> WAG & 1-Step Transitive WAG -> WAG)

```ts
import { exchangeTokenForWag, WAG_TOKEN_TYPE } from "@agentregistrar/wag";

// 1-step transitive federation: Claude WAG -> Agent Registrar -> Datadog WAG
const outbound = await exchangeTokenForWag({
  tokenEndpoint: "https://agentregistrar.dev/api/oauth/token",
  subjectToken: inboundClaudeWag,
  subjectTokenType: WAG_TOKEN_TYPE,
  audience: "https://mcp.datadoghq.com",
  scope: "metrics:read",
});
```

## Verifying Agent Registrar Gateway Access Tokens (`ar-gw-access+jwt`)

`verifyGatewayAccessToken` requires `expectedIssuer`, `expectedAudience`, and `expectedOrgId` so audience and tenant isolation can never be accidentally omitted:

```ts
import { verifyGatewayAccessToken, JwksCache } from "@agentregistrar/wag";

const jwksCache = new JwksCache();

const verified = await verifyGatewayAccessToken(bearerToken, {
  expectedIssuer: "https://agentregistrar.dev",
  expectedAudience: "https://gw.acme.internal/mcp",
  expectedOrgId: "00000000-0000-0000-0000-000000000001",
  jwksCache,
});
```

## Production Replay Protection

`createWagVerifier` installs a bounded `MemoryJtiReplayStore` by default. For multi-instance deployments, pass a distributed `JtiReplayStore` backed by Redis, Postgres, or Durable Objects:

```ts
import { createWagVerifier, type JtiReplayStore } from "@agentregistrar/wag";

const redisReplayStore: JtiReplayStore = {
  async consume(issuer, jti, expiresAtMs) {
    const ttlMs = Math.max(1_000, expiresAtMs - Date.now());
    const result = await redis.set(`wag:jti:${issuer}:${jti}`, "1", "PX", ttlMs, "NX");
    return result === "OK";
  },
};

const wag = createWagVerifier({
  expectedIssuer: "https://agentregistrar.dev/issuers/org_123",
  expectedAudience: "https://api.example.com",
  replayStore: redisReplayStore,
});
```

## API Reference

| Export | Description |
| :--- | :--- |
| `verifyWagToken(jwt, options)` | Verifies a WAG (`oauth-wag+jwt` / `claude_tag`) assertion with multi-alg WebCrypto, claim checks, tenant binding, and optional `jti` replay protection. |
| `verifyGatewayAccessToken(jwt, options)` | Verifies an Agent Registrar `ar-gw-access+jwt` with mandatory `expectedAudience` and `expectedOrgId`, plus `iat`/TTL validation. |
| `createWagVerifier(config)` | Creates a reusable verifier with shared `JwksCache` and default bounded `MemoryJtiReplayStore`. |
| `verifyWagRequest(request, config)` | Verifies a Fetch `Request` / headers carrying `Authorization: Bearer <wag>` and returns a ready `Response` on failure. |
| `extractBearerToken(input)` | Extracts a `Bearer` token from a `Request`, `Headers`, Express-style request, or raw header string. |
| `discoverWagIssuer(issuerUrl, options?)` | Discovers issuer metadata across RFC 8414 path-insertion, RFC 8414 path-appended, and OIDC Discovery with strict `issuer` match and SSRF protection. |
| `JwksCache` | TTL-cached JWKS client with built-in SSRF blocking, 256 KiB cap, `kid`-miss cooldown, and single-flight coalescing. |
| `MemoryJtiReplayStore` | Bounded, self-pruning in-memory `JtiReplayStore`. |
| `exchangeWagGrant(options)` | Performs a client-free RFC 7523 `jwt-bearer` token exchange. |
| `exchangeTokenForWag(options)` | Performs an RFC 8693 `token-exchange` (access token -> WAG or transitive WAG -> WAG). |
| `discoverProtectedResource(resourceUrl, options?)` | Discovers RFC 9728 Protected Resource Metadata. |
| `buildProtectedResourceMetadata(options)` | Builds a conformant RFC 9728 Protected Resource Metadata document. |
| `buildWagAsMetadata(options)` | Builds a conformant RFC 8414 Authorization Server Metadata document (including `response_types_supported: []` and WAG grant profile). |
| `assertSafeUrl` / `isPrivateOrReservedIp` / `normalizeIssuerUrl` | Runtime-neutral SSRF guards. |
| `WagVerificationError` / `isWagVerificationError` | Structured error with granular `code`, OAuth `oauthError`, HTTP `status`, and `toOAuthErrorBody()`. |

## Development

```bash
pnpm install
pnpm typecheck
pnpm build
pnpm test
```

## License

[Apache-2.0](LICENSE)
