# `@agentregistrar/wag`

Zero-dependency, pure-WebCrypto TypeScript SDK for the **IETF Workload Authorization Grant (WAG)** (`draft-carleton-workload-authz-grant-02`, co-authored across Anthropic, OpenAI, Okta, Ping Identity, and Defakto Security) and MCP `ext-auth`.

Works with **any** WAG issuer — Anthropic Claude Managed Agents, Claude Tag, OpenAI, Okta, Ping Identity, Defakto Security, or custom OIDC / RFC 8414 Workload Identity Providers — across **Node.js 20+**, **Cloudflare Workers**, **Deno**, **Bun**, and **Vercel Edge**.

## How Workload Authorization Grant Works

WAG separates **workload authentication** (performed by a Workload Identity Provider) from **resource authorization** (performed by an OAuth 2.0 Authorization Server) using short-lived, single-use JWT assertions (`oauth-wag+jwt`):

### Standard Two-Step OAuth Flow (Recommended)

```text
Workload IdP ──► WAG (oauth-wag+jwt)
                    │
                    ▼  POST /oauth/token (RFC 7523 jwt-bearer)
            Authorization Server
                    │
                    ▼  Access Token (RFC 9068 at+jwt)
            Resource / MCP Server
```

1. The **Workload Identity Provider (WIdP)** mints a signed, short-lived WAG assertion (`typ: oauth-wag+jwt`) bound to the target Authorization Server's `aud` and a unique `jti`.
2. The **Workload / Agent Client** discovers the server via RFC 9728 / RFC 8414 and exchanges the WAG at `POST /oauth/token` using `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523) — no client secret required.
3. The **Authorization Server** verifies the WAG signature, `typ`/`crit`/`alg` headers, single-use `jti`, and provider/tenant binding, then mints a scoped RFC 9068 access token (`typ: at+jwt`) bound to the requested `resource`.
4. The **Resource / MCP Server** verifies the `at+jwt` Bearer token and enforces scopes.

### Direct-Bearer Gateway Profile (e.g. Anthropic Claude Tag)

In direct-bearer deployments, a workload presents its signed assertion directly as `Authorization: Bearer <wag>` to an API gateway or resource endpoint (`createWagVerifier`), without a separate `/token` exchange step.

## Features

- **Zero runtime dependencies, pure WebCrypto** — uses `crypto.subtle` and standard `fetch` (`ES256`, `ES384`, `RS256`, `PS256`, `EdDSA`) across Node.js 20+, Cloudflare Workers, Deno, Bun, and Vercel Edge.
- **Complete coverage of all 4 WAG roles:**
  - **Authorization Server:** `createWagTokenEndpoint`, `handleWagTokenRequest`, `parseWagTokenRequest`, and `verifyWagToken` with multi-provider `WagProviderRegistration[]`.
  - **Resource / MCP Server:** `createAccessTokenVerifier` & `verifyAccessToken` for RFC 9068 `at+jwt`, `buildProtectedResourceMetadata`, plus `createWagVerifier` for direct-bearer gateways.
  - **Workload / Agent Client:** `exchangeWagGrant` (RFC 7523), `exchangeTokenForWag` (RFC 8693, including `actorToken` delegation and transitive WAG-to-WAG federation), `discoverProtectedResource` (RFC 9728), and `discoverWagIssuer` (RFC 8414 / OIDC).
  - **Workload Identity Provider / Testing:** `signWagToken`, `signAccessToken`, `generateWagKeyPair`, `exportPublicJwk`, and `buildWagAsMetadata`.
- **Hardened security by default:**
  - Strict RFC 8725 / RFC 7515 `alg` enforcement (rejects `alg: "none"`, symmetric `HS*`, embedded key headers `jwk`/`jku`/`x5u`/`x5c`, and private keys in JWKS), `crit` header rejection, and normalized `typ` validation.
  - Mandatory shared-issuer tenant isolation (`KNOWN_SHARED_WAG_ISSUERS`) via `tenantClaimName` / `tenantClaimValue` or `subjectPrefix`.
  - Registration-scoped single-use `jti` replay protection (`JtiReplayStore`, bounded `MemoryJtiReplayStore`).
  - Built-in SSRF protection (`assertSafeUrl`, `assertValidIssuerIdentifier`, `isPrivateOrReservedIp`, `normalizeIssuerUrl`) blocking loopback, RFC 1918, link-local, cloud metadata, IPv6/6to4/NAT64, and octal IP representations, plus redirect blocking, 256 KiB response caps, `kid`-miss refresh cooldown, and single-flight JWKS coalescing.

## Install

```bash
npm install @agentregistrar/wag
```

```bash
pnpm add @agentregistrar/wag
```

## Quickstarts

### 1. Self-Contained MCP Server / OAuth AS (Standard WAG in Hono / Cloudflare Workers)

Expose RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, an RFC 7523 WAG `/oauth/token` endpoint accepting multiple WIdP registrations, and an RFC 9068 `at+jwt`-protected `/mcp` endpoint:

```ts
import { Hono } from "hono";
import {
  buildProtectedResourceMetadata,
  buildWagAsMetadata,
  createAccessTokenVerifier,
  createWagTokenEndpoint,
  generateWagKeyPair,
} from "@agentregistrar/wag";

const asKeyPair = await generateWagKeyPair("ES256");

const tokenEndpoint = createWagTokenEndpoint({
  expectedAudience: "https://mcp.example.com",
  providers: [
    { issuer: "https://agents.acme.example" },
    {
      issuer: "https://identity.anthropic.com/agents",
      tenantClaimName: "tenant",
      tenantClaimValue: "org_01HXYZ",
    },
  ],
  allowedResources: ["https://mcp.example.com/mcp"],
  accessTokenSigner: {
    issuer: "https://mcp.example.com",
    key: asKeyPair.privateKey,
    alg: "ES256",
    kid: asKeyPair.kid,
    ttlSeconds: 300,
  },
});

const mcpAuth = createAccessTokenVerifier({
  expectedIssuer: "https://mcp.example.com",
  expectedAudience: "https://mcp.example.com/mcp",
  jwks: { keys: [asKeyPair.publicJwk] },
  requiredScopes: ["tools:read"],
  resourceMetadataUrl:
    "https://mcp.example.com/.well-known/oauth-protected-resource",
});

const app = new Hono();

app.get("/.well-known/oauth-protected-resource", (c) =>
  c.json(
    buildProtectedResourceMetadata({
      resource: "https://mcp.example.com/mcp",
      authorizationServers: ["https://mcp.example.com"],
      scopesSupported: ["tools:read", "tools:execute"],
    }),
  ),
);

app.get("/.well-known/oauth-authorization-server", (c) =>
  c.json(
    buildWagAsMetadata({
      issuer: "https://mcp.example.com",
      tokenEndpoint: "https://mcp.example.com/oauth/token",
      jwksUri: "https://mcp.example.com/.well-known/jwks.json",
    }),
  ),
);

app.get("/.well-known/jwks.json", (c) =>
  c.json({ keys: [asKeyPair.publicJwk] }),
);

app.post("/oauth/token", (c) => tokenEndpoint.handle(c.req.raw));

app.post("/mcp", async (c) => {
  const auth = await mcpAuth.verifyRequest(c.req.raw);
  if (!auth.ok) return auth.response;

  return c.json({ ok: true });
});

export default app;
```

### 2. Direct-Bearer Gateway Mode (`claude_tag` Profile)

For direct-bearer gateways (such as Anthropic Claude Tag) where the workload assertion itself is sent in `Authorization: Bearer <wag>`:

- Always key database records and ACLs on `verified.assertion.principalKey` (the WAG §4 compound `(registration, sub)` identifier) — **never** on `subject` alone, and **never** authorize on `displayNickname`.
- `createWagVerifier` installs `MemoryJtiReplayStore` by default for single-use assertions. If an upstream gateway caches and replays the same bearer token across multiple HTTP requests, explicitly set `replayStore: null` (or configure a shared policy appropriate for your gateway).

#### Cloudflare Workers

```ts
import { createWagVerifier } from "@agentregistrar/wag";

const wag = createWagVerifier({
  expectedIssuer: "https://identity.anthropic.com/agents",
  expectedAudience: "https://api.example.com",
  profile: "claude_tag",
  tenantClaimName: "tenant",
  tenantClaimValue: "org_01HXYZ",
  // Set `replayStore: null` only if upstream caches bearer tokens across multiple requests;
  // omit (uses MemoryJtiReplayStore) or pass a JtiReplayStore for single-use assertions.
});

export default {
  async fetch(request: Request): Promise<Response> {
    const verified = await wag.verifyRequest(request);
    if (!verified.ok) return verified.response;

    return Response.json({
      principalKey: verified.assertion.principalKey,
      subject: verified.assertion.subject,
      scopes: verified.assertion.scopes,
    });
  },
};
```

#### Express

```ts
import express from "express";
import { createWagVerifier } from "@agentregistrar/wag";

const wag = createWagVerifier({
  expectedIssuer: "https://identity.anthropic.com/agents",
  expectedAudience: "https://api.example.com",
  profile: "claude_tag",
  tenantClaimName: "tenant",
  tenantClaimValue: "org_01HXYZ",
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

### 3. Agent / Workload Client (`exchangeWagGrant` & `exchangeTokenForWag`)

#### Client-Free Discovery + RFC 7523 `jwt-bearer` Exchange

```ts
import {
  discoverProtectedResource,
  discoverWagIssuer,
  exchangeWagGrant,
} from "@agentregistrar/wag";

const prm = await discoverProtectedResource("https://mcp.example.com/mcp");
const issuerUrl = prm.metadata.authorization_servers?.[0];
if (!issuerUrl) throw new Error("No authorization server advertised");

const as = await discoverWagIssuer(issuerUrl);
if (!as.tokenEndpoint) throw new Error("No token endpoint advertised");

const token = await exchangeWagGrant({
  tokenEndpoint: as.tokenEndpoint,
  assertion: wagJwt,
  resource: prm.resource,
  scope: ["tools:read", "tools:execute"],
});
```

#### RFC 8693 `token-exchange` (Transitive WAG & `actorToken` Delegation)

```ts
import { exchangeTokenForWag, WAG_TOKEN_TYPE } from "@agentregistrar/wag";

// 1-step transitive federation with optional RFC 8693 actor_token delegation
const outbound = await exchangeTokenForWag({
  tokenEndpoint: "https://auth.example.com/oauth/token",
  subjectToken: inboundWag,
  subjectTokenType: WAG_TOKEN_TYPE,
  actorToken: orchestratorToken,
  audience: "https://mcp.datadoghq.com",
  resource: "https://mcp.datadoghq.com/mcp",
  scope: "metrics:read",
});
```

### 4. Minting WAGs (Workload Identity Providers & Zero-Dep Integration Tests)

Generate WebCrypto key pairs and sign compliant `oauth-wag+jwt` assertions with zero external dependencies:

```ts
import { generateWagKeyPair, signWagToken } from "@agentregistrar/wag";

const kp = await generateWagKeyPair("ES256");

const assertion = await signWagToken({
  issuer: "https://agents.acme.example",
  subject: "agent/7f3d9as3",
  audience: "https://auth.example.com",
  key: kp.privateKey,
  kid: kp.kid,
  ttlSeconds: 60,
  scope: ["tickets:read"],
  nickname: "Database Migration helper",
  roles: ["databases-team"],
});
```

### 5. Production Replay Protection (Redis / Postgres / Durable Objects)

`createWagVerifier` and `createWagTokenEndpoint` install a bounded `MemoryJtiReplayStore` by default. For multi-instance production deployments, implement `JtiReplayStore` (`consume(registrationId, jti, expiresAtMs)`) backed by an atomic distributed store:

```ts
import { createWagVerifier, type JtiReplayStore } from "@agentregistrar/wag";

const redisReplayStore: JtiReplayStore = {
  async consume(registrationId, jti, expiresAtMs) {
    const ttlMs = Math.max(1_000, expiresAtMs - Date.now());
    const result = await redis.set(
      `wag:jti:${registrationId}:${jti}`,
      "1",
      "PX",
      ttlMs,
      "NX",
    );
    return result === "OK";
  },
};

const wag = createWagVerifier({
  expectedIssuer: "https://agents.acme.example",
  expectedAudience: "https://api.example.com",
  replayStore: redisReplayStore,
});
```

## API Reference

| Export | Role / Category | Description |
| :--- | :--- | :--- |
| `verifyWagToken(jwt, options)` | Authorization Server / Verifier | Verifies a WAG (`oauth-wag+jwt` / `claude_tag`) assertion with multi-alg WebCrypto, `crit`/`typ` checks, tenant binding, compound `principalKey`, and `jti` replay protection. |
| `createWagTokenEndpoint(config)` | Authorization Server | Creates a reusable RFC 7523 WAG `/oauth/token` handler validating multi-provider `WagProviderRegistration[]` and minting scoped RFC 9068 `at+jwt` access tokens. |
| `handleWagTokenRequest(request, config)` | Authorization Server | Stateless handler for a Fetch `Request` to an RFC 7523 WAG token endpoint. |
| `parseWagTokenRequest(request)` | Authorization Server | Parses and validates an `application/x-www-form-urlencoded` RFC 7523 `jwt-bearer` token request. |
| `signWagToken(options)` | WIdP / Testing | Signs a compliant `oauth-wag+jwt` Workload Authorization Grant using WebCrypto. |
| `generateWagKeyPair(alg?)` | WIdP / AS / Testing | Generates a WebCrypto signing key pair (`privateKey`, `publicKey`, `publicJwk`, `kid`, `alg`). |
| `exportPublicJwk(publicKey, options?)` | WIdP / AS / Testing | Exports a `CryptoKey` public key as a safe `PublicJwk` (never includes private key material). |
| `signAccessToken(options)` | Authorization Server | Signs an RFC 9068 `at+jwt` access token with audience, resource, scope, and principal claims. |
| `verifyAccessToken(jwt, options)` | Resource / MCP Server | Verifies an RFC 9068 `at+jwt` access token with signature, issuer, audience, scope, and expiration checks. |
| `createAccessTokenVerifier(config)` | Resource / MCP Server | Creates a reusable `at+jwt` verifier with shared `JwksCache` and `verifyRequest()` middleware. |
| `verifyAccessTokenRequest(request, config)` | Resource / MCP Server | Verifies an incoming `Authorization: Bearer <at+jwt>` request and returns an RFC 6750 / RFC 9728 `Response` on failure. |
| `createWagVerifier(config)` | Direct-Bearer Gateway | Creates a reusable direct-bearer WAG verifier with shared `JwksCache` and default bounded `MemoryJtiReplayStore`. |
| `verifyWagRequest(request, config)` | Direct-Bearer Gateway | Verifies a Fetch `Request` / headers carrying `Authorization: Bearer <wag>` and returns a ready `Response` on failure. |
| `extractBearerToken(input)` | HTTP Middleware | Extracts a `Bearer` token from a `Request`, `Headers`, Express-style request, or raw header string. |
| `exchangeWagGrant(options)` | Agent / Client | Performs a client-free RFC 7523 `jwt-bearer` token exchange at an Authorization Server's token endpoint. |
| `exchangeTokenForWag(options)` | Agent / Client | Performs an RFC 8693 `token-exchange` (access token -> WAG, transitive WAG -> WAG, and `actorToken` delegation). |
| `discoverWagIssuer(issuerUrl, options?)` | Discovery | Discovers issuer metadata across RFC 8414 path-insertion, RFC 8414 path-appended, and OIDC Discovery with strict `issuer` match and SSRF protection. |
| `discoverProtectedResource(resourceUrl, options?)` | Discovery | Discovers RFC 9728 Protected Resource Metadata with SSRF protection and resource matching. |
| `buildProtectedResourceMetadata(options)` | Metadata Builder | Builds a conformant RFC 9728 Protected Resource Metadata document for `/.well-known/oauth-protected-resource`. |
| `buildWagAsMetadata(options)` | Metadata Builder | Builds a conformant RFC 8414 Authorization Server Metadata document (`response_types_supported: []` and WAG grant profile). |
| `JwksCache` | Caching / Security | TTL-cached JWKS client with SSRF blocking, 256 KiB cap, `kid`-miss cooldown, and single-flight request coalescing. |
| `MemoryJtiReplayStore` | Replay Protection | Bounded, self-pruning in-memory `JtiReplayStore` keyed by `(registrationId, jti)`. |
| `assertSafeUrl(url, options?)` | SSRF Protection | Validates that a URL is HTTPS (or explicitly allowed localhost) and not targeting private/reserved IPs. |
| `assertValidIssuerIdentifier(issuer, options?)` | SSRF / Validation | Validates an issuer URL conforms to RFC 8414 / WAG issuer identifier rules (no query, fragment, or userinfo). |
| `isPrivateOrReservedIp(ip)` | SSRF Protection | Detects loopback, RFC 1918, link-local, cloud metadata, CGNAT, 6to4, NAT64, and reserved IPv4/IPv6 addresses. |
| `normalizeIssuerUrl(issuerUrl, options?)` | SSRF / Validation | Validates and normalizes an issuer URL (stripping trailing slashes and enforcing SSRF rules). |
| `WagVerificationError` | Errors | Structured error with granular `code`, OAuth `oauthError`, HTTP `status`, and `toOAuthErrorBody()`. |
| `isWagVerificationError(err)` | Errors | Type guard for `WagVerificationError`. |

## Security Best Practices Checklist

- **Key principals on `principalKey`, never `sub` alone (WAG §4):** Two different Workload Identity Providers or tenant registrations can assign overlapping `sub` strings (e.g., `agent-1`). Always key accounts, audit logs, and ACLs on the compound `(registration, sub)` identifier (`assertion.principalKey`).
- **Treat `nickname` (`displayNickname`) as untrusted UI text (WAG §5.1, §10):** `nickname` is strictly display-only metadata. Never make authorization, routing, or impersonation decisions based on `nickname`.
- **Isolate shared multi-tenant WIdPs (WAG §6.3, §10):** For shared issuers (such as those in `KNOWN_SHARED_WAG_ISSUERS`, e.g., `https://identity.anthropic.com/agents`), always require `tenantClaimName` + `tenantClaimValue` or `subjectPrefix` so another tenant on the same WIdP cannot authenticate to your server.
- **Guard against Node.js DNS rebinding on untrusted URLs:** `@agentregistrar/wag` uses zero `node:*` imports so it runs identically across Edge/Workers/Node. Its built-in SSRF checks validate URL schemes, hostnames, and IP literals (including IPv4/IPv6/6to4/NAT64/octal forms) before calling `fetch`, and disable redirects. In Node.js, if you call `discoverProtectedResource` or `discoverWagIssuer` on **untrusted user-supplied URLs**, pair it with an allowlist or a DNS-pinning / egress-filtered custom `fetch` option to defend against DNS rebinding.
- **Use a distributed `JtiReplayStore` in multi-instance production:** `MemoryJtiReplayStore` only protects a single process/isolate. Use Redis, Postgres, or Durable Objects for horizontal deployments.

## Examples

See [`examples/`](examples/README.md) for runnable end-to-end integrations:

- [`examples/mcp-typescript-sdk-wif/`](examples/mcp-typescript-sdk-wif/README.md) — SEP-1933 `WorkloadIdentityProvider` (`@modelcontextprotocol/client`) paired with `@agentregistrar/wag` AS + RFC 9068 `at+jwt` MCP Resource Server.

## Development

```bash
pnpm install
pnpm typecheck
pnpm build
pnpm test
```

## License

[Apache-2.0](LICENSE)
