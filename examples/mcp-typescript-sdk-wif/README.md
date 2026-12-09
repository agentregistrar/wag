# MCP TypeScript SDK WIF (`WorkloadIdentityProvider`) + `@agentregistrar/wag`

Self-verifying end-to-end example pairing `@modelcontextprotocol/client`'s SEP-1933 `WorkloadIdentityProvider` (from [`modelcontextprotocol/typescript-sdk#2572`](https://github.com/modelcontextprotocol/typescript-sdk/pull/2572), tracking [`modelcontextprotocol/typescript-sdk#2576`](https://github.com/modelcontextprotocol/typescript-sdk/issues/2576)) with `@agentregistrar/wag` on the Authorization Server and MCP Resource Server side.

> **Note:** Until `modelcontextprotocol/typescript-sdk#2572` is merged and published to npm, `@modelcontextprotocol/client` and `@modelcontextprotocol/server` are pinned to the PR #2572 `pkg.pr.new` preview tarballs in `package.json`.

## What it demonstrates

1. **401 + RFC 9728 discovery:** Unauthenticated `POST /mcp` returns `401` with `WWW-Authenticate: Bearer resource_metadata="..."`.
2. **SEP-1933 `jwt-bearer` ↔ WAG AS → RFC 9068 `at+jwt`:** `WorkloadIdentityProvider` discovers the AS via RFC 8414, obtains a fresh `oauth-wag+jwt` assertion from the simulated Workload IdP (`POST /widp/assertion`), exchanges it at `POST /oauth/token` (`createWagTokenEndpoint`), receives a scoped RFC 9068 `at+jwt` access token, and calls the `whoami` MCP tool.
3. **Invalid assertion rejection:** A malformed assertion fails loudly with `WorkloadAssertionRejectedError` without retrying.
4. **Single-use `jti` replay protection:** Reusing a previously redeemed `oauth-wag+jwt` assertion is rejected by `@agentregistrar/wag`'s `MemoryJtiReplayStore`.

## Run it

From `/path/to/wag`:

```bash
pnpm build
cd examples/mcp-typescript-sdk-wif
pnpm install
pnpm verify
```

Or run the server and client in two terminals:

```bash
# Terminal 1
pnpm server -- --port 3456

# Terminal 2
pnpm client -- --url http://127.0.0.1:3456/mcp
```
