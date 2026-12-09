# `@agentregistrar/wag` Examples

Runnable, self-verifying examples showing `@agentregistrar/wag` paired with MCP SDKs and OAuth clients.

| Example | Description |
| --- | --- |
| [`mcp-typescript-sdk-wif/`](./mcp-typescript-sdk-wif/README.md) | End-to-end SEP-1933 (`WorkloadIdentityProvider` from `modelcontextprotocol/typescript-sdk#2572`) ↔ WAG Authorization Server & RFC 9068 `at+jwt` MCP Resource Server |
| [`cloudflare-remote-mcp-wag/`](./cloudflare-remote-mcp-wag/README.md) | Stateless remote MCP server on Cloudflare Workers (`agents` `createMcpHandler`, Hono, Wrangler) authenticated with WAG |
| [`vercel-mcp-wag/`](./vercel-mcp-wag/README.md) | Remote MCP server on Vercel / Next.js App Router (`mcp-handler` v2 `createMcpHandler` + `withMcpAuth`) authenticated with WAG |
