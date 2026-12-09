import assert from "node:assert/strict";

import {
  Client,
  StreamableHTTPClientTransport,
  WorkloadAssertionRejectedError,
  WorkloadIdentityProvider,
} from "@modelcontextprotocol/client";

function parseUrl(): string {
  const idx = process.argv.indexOf("--url");
  if (idx !== -1 && process.argv[idx + 1]) {
    return process.argv[idx + 1]!;
  }
  return process.env.MCP_URL ?? "http://127.0.0.1:3456/mcp";
}

const mcpUrl = parseUrl();
const baseUrl = new URL(mcpUrl).origin;

async function mintAssertion(audience: string): Promise<string> {
  const response = await fetch(`${baseUrl}/widp/assertion`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ audience }),
  });
  assert.equal(response.status, 200, "WIdP assertion minting must succeed");
  const data = (await response.json()) as { assertion: string };
  assert.ok(data.assertion, "WIdP must return an assertion");
  return data.assertion;
}

// 1. Unauthenticated request returns 401 with RFC 9728 WWW-Authenticate challenge.
const unauth = await fetch(mcpUrl, {
  method: "POST",
  headers: {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
});
assert.equal(unauth.status, 401, "unauthenticated MCP request must return 401");
const wwwAuth = unauth.headers.get("www-authenticate") ?? "";
assert.match(wwwAuth, /Bearer/);
assert.match(wwwAuth, /oauth-protected-resource/);
console.log("PASS 1/4: 401 + RFC 9728 WWW-Authenticate challenge");

// 2. WorkloadIdentityProvider -> WAG AS (/oauth/token) -> at+jwt -> MCP whoami tool.
const provider = new WorkloadIdentityProvider({
  clientId: "demo-workload",
  assertion: async (ctx) => mintAssertion(ctx.authorizationServerUrl),
  expectedIssuer: baseUrl,
  scope: "mcp:tools",
});

const client = new Client({
  name: "wag-wif-example-client",
  version: "1.0.0",
});

await client.connect(
  new StreamableHTTPClientTransport(new URL(mcpUrl), {
    authProvider: provider,
  }),
);

const tokens = provider.tokens();
assert.ok(tokens?.access_token, "WorkloadIdentityProvider must obtain an access token");
assert.equal(tokens?.token_type, "Bearer");

const { tools } = await client.listTools();
assert.ok(
  tools.some((t) => t.name === "whoami"),
  "whoami tool must be listed",
);

const result = await client.callTool({ name: "whoami", arguments: {} });
const firstBlock = Array.isArray(result.content) ? result.content[0] : undefined;
const text =
  firstBlock && firstBlock.type === "text" ? firstBlock.text : "";
const seen = JSON.parse(text) as {
  clientId: string;
  scopes: string[];
  subject: string;
  issuer: string;
};

assert.equal(
  seen.subject,
  "demo-widp:spiffe%3A%2F%2Fdemo.example%2Fmcp-workload",
  "WAG principalKey must round-trip as access token subject",
);
assert.equal(seen.issuer, baseUrl, "AS issuer must round-trip");
assert.ok(
  seen.scopes.includes("mcp:tools"),
  "granted mcp:tools scope must round-trip",
);

await client.close();
console.log("PASS 2/4: SEP-1933 WIF -> WAG AS -> RFC 9068 at+jwt -> whoami");

// 3. Invalid assertion fails loudly without retry or interactive fallback.
const badProvider = new WorkloadIdentityProvider({
  clientId: "demo-workload",
  assertion: "not.a.jwt",
  expectedIssuer: baseUrl,
});
const badClient = new Client({
  name: "wag-wif-example-bad-client",
  version: "1.0.0",
});
await assert.rejects(
  badClient.connect(
    new StreamableHTTPClientTransport(new URL(mcpUrl), {
      authProvider: badProvider,
    }),
  ),
  WorkloadAssertionRejectedError,
);
console.log("PASS 3/4: invalid assertion rejected with WorkloadAssertionRejectedError");

// 4. WAG single-use jti replay protection rejects reusing the same assertion.
const staticAssertion = await mintAssertion(baseUrl);

const firstStaticClient = new Client({
  name: "wag-wif-example-static-1",
  version: "1.0.0",
});
await firstStaticClient.connect(
  new StreamableHTTPClientTransport(new URL(mcpUrl), {
    authProvider: new WorkloadIdentityProvider({
      clientId: "demo-workload",
      assertion: staticAssertion,
      expectedIssuer: baseUrl,
      scope: "mcp:tools",
    }),
  }),
);
await firstStaticClient.close();

const replayClient = new Client({
  name: "wag-wif-example-static-replay",
  version: "1.0.0",
});
await assert.rejects(
  replayClient.connect(
    new StreamableHTTPClientTransport(new URL(mcpUrl), {
      authProvider: new WorkloadIdentityProvider({
        clientId: "demo-workload",
        assertion: staticAssertion,
        expectedIssuer: baseUrl,
        scope: "mcp:tools",
      }),
    }),
  ),
  WorkloadAssertionRejectedError,
);
console.log("PASS 4/4: replayed jti rejected by WAG replay store");
