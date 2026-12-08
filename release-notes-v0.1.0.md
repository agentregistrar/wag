# Release Notes — `@agentregistrar/wag` `v0.1.0`

Initial open-source release of `@agentregistrar/wag`: a zero-dependency, pure-WebCrypto TypeScript toolkit for the **OAuth Workload Authorization Grant (WAG)** (`draft-carleton-workload-authz-grant-02` & MCP `ext-auth`).

Works with any WAG issuer (Anthropic Claude Managed Agents, Claude Tag, Agent Registrar, Defakto, Okta, or custom OIDC/RFC 8414 issuers) across Node.js 20+, Cloudflare Workers, Deno, Bun, and Vercel Edge.

## Highlights

- **Pure WebCrypto Multi-Algorithm JWS Verification (`verifyWagToken`, `verifyGatewayAccessToken`):**
  - Supports `ES256`, `ES384`, `RS256`, `PS256`, and `EdDSA` using standard `crypto.subtle` with zero runtime dependencies.
  - Rejects `alg: "none"`, symmetric `HS*` algorithms, embedded key headers (`jwk`, `jku`, `x5u`, `x5c`), and private keys in JWKS.
  - Full WAG claim validation: RFC 7515 §4.1.9 normalized `typ` (`oauth-wag+jwt` / `application/oauth-wag+jwt`), `claude_tag` profile, single-string or 1-element array `aud`, bounded clock skew & max TTL (`<= 900s`), and tenant claim / `subjectPrefix` / `aud_tenant` binding.
  - Dedicated `verifyGatewayAccessToken` for `ar-gw-access+jwt` tokens with mandatory `expectedIssuer`, `expectedAudience`, and `expectedOrgId`.
- **Hardened Discovery & JWKS Caching (`discoverWagIssuer`, `JwksCache`):**
  - Resolves issuer metadata across RFC 8414 path-insertion, RFC 8414 path-appended, and OIDC Discovery with strict `issuer` verification.
  - Built-in SSRF protection (`assertSafeUrl`, `isPrivateOrReservedIp`, `normalizeIssuerUrl`), 256 KiB response size cap, `kid`-miss refresh cooldown, and single-flight request coalescing.
- **Replay Protection & Drop-In Middleware (`createWagVerifier`, `verifyWagRequest`, `MemoryJtiReplayStore`):**
  - Pluggable `JtiReplayStore` interface with a bounded, self-pruning `MemoryJtiReplayStore` installed by default in `createWagVerifier`.
  - Framework-agnostic `verifyWagRequest` and `extractBearerToken` for Hono, Cloudflare Workers, Express, and `@modelcontextprotocol/sdk` servers with RFC 9728 `WWW-Authenticate` challenge headers.
- **OAuth 2.0 Exchange & Metadata Builders (`exchangeWagGrant`, `exchangeTokenForWag`, `buildProtectedResourceMetadata`, `buildWagAsMetadata`):**
  - Client-free RFC 7523 `jwt-bearer` exchange and RFC 8693 `token-exchange` (including 1-step transitive WAG -> WAG federation).
  - Conformant RFC 9728 Protected Resource Metadata (`discoverProtectedResource`, `buildProtectedResourceMetadata`) and RFC 8414 AS Metadata (`buildWagAsMetadata`) helpers.
