# Changelog

All notable changes to `@agentregistrar/wag` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-08

### Added

- **Authorization Server Token Endpoint (`createWagTokenEndpoint`, `handleWagTokenRequest`, `parseWagTokenRequest`):**
  - Complete client-free RFC 7523 `jwt-bearer` `/oauth/token` implementation supporting multi-provider `WagProviderRegistration[]` verification, `allowedResources` enforcement, and RFC 9068 access token issuance.
- **RFC 9068 Access Token Support (`signAccessToken`, `verifyAccessToken`, `createAccessTokenVerifier`, `verifyAccessTokenRequest`):**
  - End-to-end signing and verification for `at+jwt` access tokens in Resource / MCP servers with `WWW-Authenticate` RFC 6750 / RFC 9728 challenge responses.
- **Workload Identity Provider & Key Management Helpers (`signWagToken`, `generateWagKeyPair`, `exportPublicJwk`):**
  - Zero-dependency WebCrypto signing and key generation utilities for WIdPs, Authorization Servers, and integration testing.
- **RFC 8693 `actorToken` Delegation:**
  - Added `actorToken` composition support to `exchangeTokenForWag`.
- **WAG §4 Compound Principal & Registration-Scoped Replay Protection:**
  - Exposed compound `(registration, sub)` `principalKey` on verified assertions and scoped `JtiReplayStore.consume(registrationId, jti, expiresAtMs)` by registration ID.
- **Hardened Validation & SSRF Protections:**
  - Added `assertValidIssuerIdentifier`, strict JWS `crit` header rejection, and expanded SSRF IP blocking for 6to4, NAT64, and octal IPv4 representations.

### Changed

- Made documentation, metadata helpers, and public API surface 100% vendor-neutral around the IETF Workload Authorization Grant (`draft-carleton-workload-authz-grant-02`).

### Removed

- Removed vendor-specific gateway access token helpers (`verifyGatewayAccessToken`, `GW_ACCESS_TOKEN_TYP`) in favor of standard RFC 9068 `at+jwt` access tokens (`verifyAccessToken`, `createAccessTokenVerifier`) and standard WAG verification (`verifyWagToken`, `createWagVerifier`).

## [0.1.0] - 2026-12-08

### Added

- Initial open-source release of `@agentregistrar/wag`: a zero-dependency, pure-WebCrypto TypeScript toolkit for the **Workload Authorization Grant (WAG)** (`draft-carleton-workload-authz-grant-02` & MCP `ext-auth`).
- **Multi-Algorithm WebCrypto JWS Verification (`verifyWagToken`):**
  - Supports `ES256`, `ES384`, `RS256`, `PS256`, and `EdDSA` using standard `crypto.subtle` with zero runtime dependencies.
  - Rejects `alg: "none"`, symmetric `HS*` algorithms, embedded key headers (`jwk`, `jku`, `x5u`, `x5c`), and private keys in JWKS.
  - Validates RFC 7515 §4.1.9 normalized `typ` (`oauth-wag+jwt` / `application/oauth-wag+jwt`), `claude_tag` profile, single-string or 1-element array `aud`, bounded clock skew & max TTL (`<= 900s`), and tenant claim / `subjectPrefix` / `aud_tenant` binding.
- **Hardened Discovery & JWKS Caching (`discoverWagIssuer`, `discoverProtectedResource`, `JwksCache`):**
  - Resolves issuer metadata across RFC 8414 path-insertion, RFC 8414 path-appended, and OIDC Discovery with strict `issuer` verification.
  - Built-in SSRF protection (`assertSafeUrl`, `isPrivateOrReservedIp`, `normalizeIssuerUrl`), 256 KiB response size cap, `kid`-miss refresh cooldown, and single-flight request coalescing.
- **Replay Protection & Drop-In Middleware (`createWagVerifier`, `verifyWagRequest`, `extractBearerToken`, `MemoryJtiReplayStore`):**
  - Pluggable `JtiReplayStore` interface with a bounded, self-pruning `MemoryJtiReplayStore`.
  - Framework-agnostic `verifyWagRequest` for Hono, Cloudflare Workers, Express, and MCP servers with RFC 9728 `WWW-Authenticate` challenge headers.
- **OAuth 2.0 Exchange & Metadata Builders (`exchangeWagGrant`, `exchangeTokenForWag`, `buildProtectedResourceMetadata`, `buildWagAsMetadata`):**
  - Client-free RFC 7523 `jwt-bearer` exchange, RFC 8693 `token-exchange` (including 1-step transitive WAG -> WAG federation), RFC 9728 Protected Resource Metadata, and RFC 8414 AS Metadata builders.
