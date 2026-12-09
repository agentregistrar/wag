import {
  generateWagKeyPair,
  signWagToken,
  type GeneratedWagKeyPair,
} from "@agentregistrar/wag";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";

const ORIGIN = "https://mcp.example.test";
const WIDL_ISSUER = "https://widp.example.test";

interface JsonRpcResponse {
  jsonrpc: string;
  id: number | string | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

async function parseMcpResponse(response: Response): Promise<JsonRpcResponse> {
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("text/event-stream")) {
    const body = await response.text();
    const dataLines = body
      .split("\n")
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).trim())
      .filter(Boolean);
    const last = dataLines.at(-1);
    if (!last) {
      throw new Error(`Empty SSE response: ${body}`);
    }
    return JSON.parse(last) as JsonRpcResponse;
  }
  return (await response.json()) as JsonRpcResponse;
}

async function callMcp(
  app: ReturnType<typeof createApp>,
  accessToken: string,
  method: string,
  params: Record<string, unknown> = {},
  id = 1,
): Promise<{ status: number; payload: JsonRpcResponse }> {
  const response = await app.fetch(
    new Request(`${ORIGIN}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id,
        method,
        params,
      }),
    }),
  );

  const payload = await parseMcpResponse(response);
  return { status: response.status, payload };
}

async function exchangeWag(
  app: ReturnType<typeof createApp>,
  assertion: string,
  scope: string,
): Promise<Response> {
  const body = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion,
    resource: `${ORIGIN}/mcp`,
    scope,
  });
  return app.fetch(
    new Request(`${ORIGIN}/oauth/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
      },
      body: body.toString(),
    }),
  );
}

async function setupTestApp(): Promise<{
  app: ReturnType<typeof createApp>;
  widpKey: GeneratedWagKeyPair;
}> {
  const widpKey = await generateWagKeyPair("ES256");
  const asKey = await generateWagKeyPair("ES256");
  const app = createApp({
    asKeyPair: {
      privateJwk: asKey.privateJwk,
      publicJwk: asKey.publicJwk,
      kid: asKey.kid,
    },
    providers: [
      {
        issuer: WIDL_ISSUER,
        jwks: { keys: [widpKey.publicJwk] },
      },
    ],
  });
  return { app, widpKey };
}

describe("cloudflare-remote-mcp-wag", () => {
  it("returns 401 with RFC 9728 WWW-Authenticate on unauthenticated /mcp", async () => {
    const { app } = await setupTestApp();
    const res = await app.fetch(
      new Request(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
      }),
    );

    expect(res.status).toBe(401);
    const wwwAuth = res.headers.get("www-authenticate");
    expect(wwwAuth).toContain(
      `resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource"`,
    );
  });

  it("serves RFC 9728, RFC 8414, and JWKS discovery metadata", async () => {
    const { app } = await setupTestApp();

    const prmRes = await app.fetch(
      new Request(`${ORIGIN}/.well-known/oauth-protected-resource`),
    );
    expect(prmRes.status).toBe(200);
    const prm = (await prmRes.json()) as Record<string, unknown>;
    expect(prm.resource).toBe(`${ORIGIN}/mcp`);
    expect(prm.authorization_servers).toEqual([ORIGIN]);
    expect(prm.scopes_supported).toEqual(["mcp:tools:read", "mcp:tools:execute"]);

    const asRes = await app.fetch(
      new Request(`${ORIGIN}/.well-known/oauth-authorization-server`),
    );
    expect(asRes.status).toBe(200);
    const asMeta = (await asRes.json()) as Record<string, unknown>;
    expect(asMeta.issuer).toBe(ORIGIN);
    expect(asMeta.token_endpoint).toBe(`${ORIGIN}/oauth/token`);
    expect(asMeta.jwks_uri).toBe(`${ORIGIN}/.well-known/jwks.json`);

    const jwksRes = await app.fetch(
      new Request(`${ORIGIN}/.well-known/jwks.json`),
    );
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as { keys: Array<{ kty: string; d?: string }> };
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0].d).toBeUndefined();
  });

  it("exchanges a WAG assertion and runs authenticated MCP tools", async () => {
    const { app, widpKey } = await setupTestApp();

    const wagJwt = await signWagToken({
      issuer: WIDL_ISSUER,
      subject: "agent-42",
      audience: ORIGIN,
      scope: ["mcp:tools:read"],
      key: widpKey.privateJwk,
      kid: widpKey.kid,
      alg: "ES256",
    });

    const tokenRes = await exchangeWag(app, wagJwt, "mcp:tools:read");
    expect(tokenRes.status).toBe(200);
    const tokenJson = (await tokenRes.json()) as {
      access_token: string;
      token_type: string;
      scope: string;
    };
    expect(tokenJson.token_type).toBe("Bearer");
    expect(tokenJson.scope).toBe("mcp:tools:read");
    expect(tokenJson.access_token).toBeTruthy();

    const init = await callMcp(
      app,
      tokenJson.access_token,
      "initialize",
      {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "wag-test-client", version: "1.0.0" },
      },
      1,
    );
    expect(init.status).toBe(200);
    expect(init.payload.error).toBeUndefined();

    const list = await callMcp(app, tokenJson.access_token, "tools/list", {}, 2);
    expect(list.status).toBe(200);
    const tools = (list.payload.result?.tools as Array<{ name: string }>) ?? [];
    expect(tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(["whoami", "add", "restricted_action"]),
    );

    const whoami = await callMcp(
      app,
      tokenJson.access_token,
      "tools/call",
      { name: "whoami", arguments: {} },
      3,
    );
    expect(whoami.status).toBe(200);
    const whoamiContent = whoami.payload.result?.content as Array<{ text: string }>;
    const identity = JSON.parse(whoamiContent[0].text) as {
      sub: string;
      issuer: string;
      scopes: string[];
    };
    expect(identity.sub).toContain("agent-42");
    expect(identity.issuer).toBe(ORIGIN);
    expect(identity.scopes).toEqual(["mcp:tools:read"]);

    const add = await callMcp(
      app,
      tokenJson.access_token,
      "tools/call",
      { name: "add", arguments: { a: 2, b: 3 } },
      4,
    );
    expect(add.status).toBe(200);
    const addContent = add.payload.result?.content as Array<{ text: string }>;
    expect(addContent[0].text).toBe("5");
  });

  it("enforces scopes on restricted_action", async () => {
    const { app, widpKey } = await setupTestApp();

    const readOnlyWag = await signWagToken({
      issuer: WIDL_ISSUER,
      subject: "agent-readonly",
      audience: ORIGIN,
      scope: ["mcp:tools:read"],
      key: widpKey.privateJwk,
      kid: widpKey.kid,
      alg: "ES256",
    });
    const readTokenRes = await exchangeWag(app, readOnlyWag, "mcp:tools:read");
    const { access_token: readToken } = (await readTokenRes.json()) as {
      access_token: string;
    };

    const denied = await callMcp(
      app,
      readToken,
      "tools/call",
      { name: "restricted_action", arguments: { action: "deploy" } },
      1,
    );
    expect(denied.status).toBe(200);
    expect(denied.payload.result?.isError).toBe(true);

    const execWag = await signWagToken({
      issuer: WIDL_ISSUER,
      subject: "agent-exec",
      audience: ORIGIN,
      scope: ["mcp:tools:read", "mcp:tools:execute"],
      key: widpKey.privateJwk,
      kid: widpKey.kid,
      alg: "ES256",
    });
    const execTokenRes = await exchangeWag(
      app,
      execWag,
      "mcp:tools:read mcp:tools:execute",
    );
    const { access_token: execToken } = (await execTokenRes.json()) as {
      access_token: string;
    };

    const allowed = await callMcp(
      app,
      execToken,
      "tools/call",
      { name: "restricted_action", arguments: { action: "deploy" } },
      2,
    );
    expect(allowed.status).toBe(200);
    expect(allowed.payload.result?.isError).not.toBe(true);
    const content = allowed.payload.result?.content as Array<{ text: string }>;
    expect(content[0].text).toContain('Executed "deploy"');
    expect(content[0].text).toContain("agent-exec");
  });

  it("rejects replayed WAG assertions with the same jti", async () => {
    const { app, widpKey } = await setupTestApp();

    const wagJwt = await signWagToken({
      issuer: WIDL_ISSUER,
      subject: "agent-replay",
      audience: ORIGIN,
      scope: ["mcp:tools:read"],
      key: widpKey.privateJwk,
      kid: widpKey.kid,
      alg: "ES256",
    });

    const first = await exchangeWag(app, wagJwt, "mcp:tools:read");
    expect(first.status).toBe(200);

    const second = await exchangeWag(app, wagJwt, "mcp:tools:read");
    expect(second.status).toBe(400);
    const errBody = (await second.json()) as { error: string };
    expect(errBody.error).toBe("invalid_grant");
  });
});
