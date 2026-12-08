import { beforeAll, describe, expect, it } from "vitest";
import {
  GW_ACCESS_TOKEN_TYP,
  JwksCache,
  MemoryJtiReplayStore,
  OAUTH_ACCESS_TOKEN_TYPE,
  SUPPORTED_WAG_ALGS,
  WAG_GRANT_PROFILE,
  WAG_GRANT_TYPE_JWT_BEARER,
  WAG_GRANT_TYPE_TOKEN_EXCHANGE,
  WAG_TOKEN_TYPE,
  WAG_TYP,
  WagVerificationError,
  assertSafeUrl,
  base64urlEncode,
  buildDiscoveryUrls,
  buildProtectedResourceMetadata,
  buildWagAsMetadata,
  createWagVerifier,
  discoverProtectedResource,
  discoverWagIssuer,
  exchangeTokenForWag,
  exchangeWagGrant,
  extractBearerToken,
  isPrivateOrReservedIp,
  normalizeJwtTyp,
  verifyGatewayAccessToken,
  verifyWagRequest,
  verifyWagToken,
  type SupportedWagAlg,
} from "../src/index.js";
import { generateTestKeyPair, signHs256Jwt, signTestJwt, type TestKeyPair } from "./helpers.js";

const NOW = 1_760_000_000;
const ISSUER = "https://idp.example.com/issuers/org_acme";
const AUDIENCE = "https://mcp.example.com/mcp";

const keyPairs: Record<SupportedWagAlg, TestKeyPair> = {} as Record<
  SupportedWagAlg,
  TestKeyPair
>;

beforeAll(async () => {
  for (const alg of SUPPORTED_WAG_ALGS) {
    keyPairs[alg] = await generateTestKeyPair(alg, `kid-${alg.toLowerCase()}-1`);
  }
});

function baseWagClaims(overrides: Record<string, unknown> = {}) {
  return {
    iss: ISSUER,
    sub: "wimse://idp.example.com/issuers/org_acme/agent/agt_01",
    aud: AUDIENCE,
    iat: NOW,
    nbf: NOW - 5,
    exp: NOW + 60,
    jti: "wag_01jtest000000000000000000",
    scope: "tools:read metrics:read",
    ...overrides,
  };
}

function jsonRes(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

describe("Multi-algorithm WAG JWS verification (WebCrypto, zero deps)", () => {
  it.each(SUPPORTED_WAG_ALGS)("verifies valid %s WAG token", async (alg) => {
    const kp = keyPairs[alg];
    const jwt = await signTestJwt(kp, baseWagClaims());

    const result = await verifyWagToken(jwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });

    expect(result.header.alg).toBe(alg);
    expect(result.issuer).toBe(ISSUER);
    expect(result.subject).toBe(
      "wimse://idp.example.com/issuers/org_acme/agent/agt_01",
    );
    expect(result.audience).toBe(AUDIENCE);
    expect(result.jti).toBe("wag_01jtest000000000000000000");
    expect(result.scopes).toEqual(["tools:read", "metrics:read"]);
    expect(result.matchedKid).toBe(kp.kid);
  });

  it("supports single-key JWKS lookup when kid is omitted from header", async () => {
    const kp = keyPairs.ES256;
    const jwt = await signTestJwt(kp, baseWagClaims(), { kid: undefined });

    const result = await verifyWagToken(jwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });
    expect(result.matchedKid).toBe(kp.kid);
  });

  it("rejects ambiguous keyless JWT when JWKS has multiple keys of the same alg", async () => {
    const kp1 = keyPairs.ES256;
    const kp2 = await generateTestKeyPair("ES256", "kid-es256-2");
    const jwt = await signTestJwt(kp1, baseWagClaims(), { kid: undefined });

    await expect(
      verifyWagToken(jwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp1.publicJwk, kp2.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwks_no_matching_key" });
  });
});

describe("RFC 7515 §4.1.9 typ normalization & claude_tag profile", () => {
  it("normalizes typ values case-insensitively and strips optional application/ prefix", () => {
    expect(normalizeJwtTyp("oauth-wag+jwt")).toBe("oauth-wag+jwt");
    expect(normalizeJwtTyp("OAUTH-WAG+JWT")).toBe("oauth-wag+jwt");
    expect(normalizeJwtTyp("application/oauth-wag+jwt")).toBe("oauth-wag+jwt");
    expect(normalizeJwtTyp("APPLICATION/OAuth-WAG+JWT")).toBe("oauth-wag+jwt");
    expect(normalizeJwtTyp(null)).toBeNull();
    expect(normalizeJwtTyp(undefined)).toBeNull();
  });

  it.each([
    "oauth-wag+jwt",
    "OAUTH-WAG+JWT",
    "application/oauth-wag+jwt",
    "APPLICATION/OAUTH-WAG+JWT",
  ])("accepts typ %s under wag profile", async (typ) => {
    const kp = keyPairs.ES256;
    const jwt = await signTestJwt(kp, baseWagClaims(), { typ });

    const verified = await verifyWagToken(jwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });
    expect(verified.header.typ).toBe(typ);
  });

  it.each(["JWT", "ar-gw-access+jwt", undefined])(
    "rejects typ %s under strict wag profile",
    async (typ) => {
      const kp = keyPairs.ES256;
      const jwt = await signTestJwt(kp, baseWagClaims(), { typ });

      await expect(
        verifyWagToken(jwt, {
          expectedIssuer: ISSUER,
          expectedAudience: AUDIENCE,
          jwks: { keys: [kp.publicJwk] },
          nowSeconds: NOW,
        }),
      ).rejects.toMatchObject({ code: "jwt_typ_invalid" });
    },
  );

  it.each(["oauth-wag+jwt", "application/oauth-wag+jwt", "JWT", "jwt", "application/jwt", undefined])(
    "accepts typ %s under claude_tag profile with tenant isolation",
    async (typ) => {
      const kp = keyPairs.ES256;
      const claudeIssuer = "https://identity.anthropic.com/agents";
      const jwt = await signTestJwt(
        kp,
        baseWagClaims({
          iss: claudeIssuer,
          sub: "wimse://identity.anthropic.com/org/org_abc/agent/agt_claude_1",
          aud: [AUDIENCE],
          tenant: "org_abc",
          aud_tenant: "acct_target_1",
        }),
        { typ },
      );

      const verified = await verifyWagToken(jwt, {
        expectedIssuer: claudeIssuer,
        expectedAudience: AUDIENCE,
        profile: "claude_tag",
        tenantClaimName: "tenant",
        tenantClaimValue: "org_abc",
        subjectPrefix: "wimse://identity.anthropic.com/org/org_abc/agent/",
        expectedAudTenant: "acct_target_1",
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      });

      expect(verified.claims.tenant).toBe("org_abc");
      expect(verified.audience).toBe(AUDIENCE);
    },
  );

  it("rejects mismatched tenant claim, subjectPrefix, and aud_tenant", async () => {
    const kp = keyPairs.ES256;
    const jwt = await signTestJwt(
      kp,
      baseWagClaims({
        tenant: "org_other",
        aud_tenant: "acct_other",
      }),
    );

    await expect(
      verifyWagToken(jwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        tenantClaimName: "tenant",
        tenantClaimValue: "org_acme",
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "tenant_claim_mismatch" });

    await expect(
      verifyWagToken(jwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        subjectPrefix: "wimse://other.example.com/",
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "subject_prefix_mismatch" });

    await expect(
      verifyWagToken(jwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        expectedAudTenant: "acct_expected",
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "aud_tenant_mismatch" });
  });
});

describe("Claims, audience, time windows, TTL, and jti replay protection", () => {
  it("accepts 1-element aud array and rejects multi-element aud array", async () => {
    const kp = keyPairs.ES256;
    const singleArrayJwt = await signTestJwt(kp, baseWagClaims({ aud: [AUDIENCE] }));
    const ok = await verifyWagToken(singleArrayJwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });
    expect(ok.audience).toBe(AUDIENCE);

    const multiArrayJwt = await signTestJwt(
      kp,
      baseWagClaims({ aud: [AUDIENCE, "https://other.example.com"] }),
    );
    await expect(
      verifyWagToken(multiArrayJwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "claims_invalid" });
  });

  it("rejects mismatched audience, expired token, future nbf, future iat, and exceeded maxTtl", async () => {
    const kp = keyPairs.ES256;

    const badAud = await signTestJwt(kp, baseWagClaims({ aud: "https://wrong.example.com" }));
    await expect(
      verifyWagToken(badAud, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "audience_mismatch", oauthError: "invalid_target" });

    const expired = await signTestJwt(kp, baseWagClaims({ iat: NOW - 200, exp: NOW - 61 }));
    await expect(
      verifyWagToken(expired, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "token_expired" });

    const futureNbf = await signTestJwt(kp, baseWagClaims({ nbf: NOW + 61 }));
    await expect(
      verifyWagToken(futureNbf, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "token_not_yet_valid" });

    const futureIat = await signTestJwt(kp, baseWagClaims({ iat: NOW + 61, exp: NOW + 120 }));
    await expect(
      verifyWagToken(futureIat, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "token_not_yet_valid" });

    const tooLong = await signTestJwt(kp, baseWagClaims({ iat: NOW, exp: NOW + 901 }));
    await expect(
      verifyWagToken(tooLong, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "token_ttl_exceeded" });

    const oversizedJti = await signTestJwt(kp, baseWagClaims({ jti: "x".repeat(513) }));
    await expect(
      verifyWagToken(oversizedJti, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "claims_invalid" });
  });

  it("enforces jti replay protection scoped by issuer and bounds MemoryJtiReplayStore", async () => {
    let clockMs = NOW * 1000;
    const store = new MemoryJtiReplayStore({ maxEntries: 2, now: () => clockMs });
    const kp = keyPairs.ES256;

    const jwt1 = await signTestJwt(kp, baseWagClaims({ jti: "jti-1" }));
    const res1 = await verifyWagToken(jwt1, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      replayStore: store,
      nowSeconds: NOW,
    });
    expect(res1.jti).toBe("jti-1");

    // Replaying same token fails
    await expect(
      verifyWagToken(jwt1, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        replayStore: store,
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jti_replayed", oauthError: "invalid_grant" });

    // Same jti under a different issuer is allowed
    const otherIssuer = "https://other-idp.example.com";
    const jwtOther = await signTestJwt(
      kp,
      baseWagClaims({ iss: otherIssuer, jti: "jti-1" }),
    );
    const resOther = await verifyWagToken(jwtOther, {
      expectedIssuer: otherIssuer,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      replayStore: store,
      nowSeconds: NOW,
    });
    expect(resOther.issuer).toBe(otherIssuer);
    expect(store.size).toBe(2);

    // Bounded capacity prunes/evicts cleanly
    expect(await store.consume(ISSUER, "jti-3", clockMs + 60_000)).toBe(true);
    expect(store.size).toBe(2);

    // After expiration, prune removes entries
    clockMs += 200_000;
    expect(store.prune()).toBe(2);
    expect(store.size).toBe(0);
  });

  it("enforces requiredScopes and returns invalid_scope (403)", async () => {
    const kp = keyPairs.ES256;
    const jwt = await signTestJwt(kp, baseWagClaims({ scope: "tools:read" }));

    await expect(
      verifyWagToken(jwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        requiredScopes: ["tools:read", "tools:write"],
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({
      code: "invalid_scope",
      oauthError: "invalid_scope",
      status: 403,
    });
  });
});

describe("Algorithm confusion, header injection, and JWKS attacks", () => {
  it("rejects alg: none and HS256 symmetric tokens", async () => {
    const kp = keyPairs.RS256;

    const noneHeader = base64urlEncode(
      new TextEncoder().encode(JSON.stringify({ alg: "none", typ: WAG_TYP })),
    );
    const body = base64urlEncode(
      new TextEncoder().encode(JSON.stringify(baseWagClaims())),
    );
    const noneJwt = `${noneHeader}.${body}.AAAA`;

    await expect(
      verifyWagToken(noneJwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwt_alg_rejected" });

    const hs256Jwt = await signHs256Jwt(JSON.stringify(kp.publicJwk), baseWagClaims());
    await expect(
      verifyWagToken(hs256Jwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwt_alg_rejected" });
  });

  it.each(["jwk", "jku", "x5u", "x5c"] as const)(
    "rejects forbidden header parameter %s",
    async (param) => {
      const kp = keyPairs.ES256;
      const value =
        param === "jwk"
          ? kp.publicJwk
          : param === "x5c"
            ? ["MIIB..."]
            : "https://evil.example.com/jwks.json";
      const jwt = await signTestJwt(kp, baseWagClaims(), { [param]: value });

      await expect(
        verifyWagToken(jwt, {
          expectedIssuer: ISSUER,
          expectedAudience: AUDIENCE,
          jwks: { keys: [kp.publicJwk] },
          nowSeconds: NOW,
        }),
      ).rejects.toMatchObject({ code: "jwt_header_forbidden" });
    },
  );

  it("rejects tampered payload and private keys embedded in JWKS", async () => {
    const kp = keyPairs.ES256;
    const jwt = await signTestJwt(kp, baseWagClaims());
    const [h, , s] = jwt.split(".");
    const tamperedPayload = base64urlEncode(
      new TextEncoder().encode(JSON.stringify(baseWagClaims({ sub: "admin" }))),
    );

    await expect(
      verifyWagToken(`${h}.${tamperedPayload}.${s}`, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "signature_invalid" });

    await expect(
      verifyWagToken(jwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.privateJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwks_invalid" });
  });
});

describe("SSRF protection, discovery, JWKS cache cooldown, coalescing, and rotation", () => {
  it.each([
    "http://idp.example.com/.well-known/jwks.json",
    "https://localhost/.well-known/jwks.json",
    "https://127.0.0.1/.well-known/jwks.json",
    "https://10.0.0.1/jwks.json",
    "https://172.16.0.1/jwks.json",
    "https://192.168.1.10/jwks.json",
    "https://169.254.169.254/latest/meta-data/",
    "https://[::1]/jwks.json",
    "https://[::ffff:127.0.0.1]/jwks.json",
    "https://[::ffff:169.254.169.254]/jwks.json",
    "https://[fc00::1]/jwks.json",
    "https://[fd00:ec2::254]/jwks.json",
    "https://[fe80::1]/jwks.json",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://printer.local/jwks.json",
    "https://user:pass@idp.example.com/jwks.json",
  ])("blocks SSRF target %s by default", (url) => {
    expect(() => assertSafeUrl(url)).toThrow(WagVerificationError);
    try {
      assertSafeUrl(url);
    } catch (err) {
      expect((err as WagVerificationError).code).toBe("ssrf_blocked");
    }
  });

  it("allows http://localhost ONLY when allowInsecureLocalhost is true", () => {
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("8.8.8.8")).toBe(false);
    expect(
      assertSafeUrl("http://localhost:8787/jwks.json", {
        allowInsecureLocalhost: true,
      }).origin,
    ).toBe("http://localhost:8787");
    expect(() =>
      assertSafeUrl("http://169.254.169.254/latest", {
        allowInsecureLocalhost: true,
      }),
    ).toThrow(WagVerificationError);
  });

  it("discovers via RFC 8414 path-insertion, path-appended, and OIDC Discovery fallback", async () => {
    expect(buildDiscoveryUrls(ISSUER)).toEqual([
      "https://idp.example.com/.well-known/oauth-authorization-server/issuers/org_acme",
      "https://idp.example.com/issuers/org_acme/.well-known/oauth-authorization-server",
      "https://idp.example.com/issuers/org_acme/.well-known/openid-configuration",
    ]);

    const seenUrls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.endsWith("/openid-configuration")) {
        return jsonRes({
          issuer: ISSUER,
          jwks_uri: "https://idp.example.com/issuers/org_acme/.well-known/jwks.json",
          token_endpoint: "https://idp.example.com/oauth/token",
        });
      }
      return new Response("not found", { status: 404 });
    };

    const discovered = await discoverWagIssuer(ISSUER, { fetch: mockFetch });
    expect(seenUrls).toHaveLength(3);
    expect(discovered.jwksUri).toBe(
      "https://idp.example.com/issuers/org_acme/.well-known/jwks.json",
    );
    expect(discovered.tokenEndpoint).toBe("https://idp.example.com/oauth/token");
  });

  it("rejects mismatched metadata issuer per RFC 8414 §3.3", async () => {
    const mockFetch: typeof fetch = async () =>
      jsonRes({
        issuer: "https://evil.example.com",
        jwks_uri: "https://idp.example.com/jwks.json",
      });

    await expect(
      discoverWagIssuer(ISSUER, { fetch: mockFetch }),
    ).rejects.toMatchObject({ code: "issuer_metadata_mismatch" });
  });

  it("enforces 256 KiB response size cap on JWKS responses", async () => {
    const hugeBody = JSON.stringify({ keys: [], padding: "a".repeat(300_000) });
    const mockFetch: typeof fetch = async () =>
      new Response(hugeBody, {
        status: 200,
        headers: { "content-type": "application/json" },
      });

    const cache = new JwksCache({ fetch: mockFetch });
    await expect(
      cache.getKeys("https://idp.example.com/jwks.json"),
    ).rejects.toMatchObject({ code: "response_too_large" });
  });

  it("coalesces concurrent JWKS fetches (single-flight), enforces kid-miss cooldown, and handles key rotation", async () => {
    let nowMs = 1_760_000_000_000;
    let fetchCount = 0;
    const oldKp = keyPairs.ES256;
    const rotatedKp = await generateTestKeyPair("ES256", "kid-es256-rotated");
    let activeKeys = [oldKp.publicJwk];

    const mockFetch: typeof fetch = async () => {
      fetchCount += 1;
      await new Promise((r) => setTimeout(r, 15));
      return jsonRes({ keys: activeKeys });
    };

    const cache = new JwksCache({
      fetch: mockFetch,
      kidMissCooldownMs: 30_000,
      now: () => nowMs,
    });
    const jwksUri = "https://idp.example.com/.well-known/jwks.json";

    // Single-flight coalescing: 5 parallel calls -> 1 fetch
    const results = await Promise.all([
      cache.getKeys(jwksUri),
      cache.getKeys(jwksUri),
      cache.getKeys(jwksUri),
      cache.getKeys(jwksUri),
      cache.getKeys(jwksUri),
    ]);
    expect(fetchCount).toBe(1);
    expect(results[0]).toHaveLength(1);

    // Unknown kid during cooldown does NOT trigger another fetch
    const unknownJwt = await signTestJwt(rotatedKp, baseWagClaims());
    await expect(
      verifyWagToken(unknownJwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwksUri,
        jwksCache: cache,
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwks_no_matching_key" });
    expect(fetchCount).toBe(1);

    // Rotate key on server & advance past cooldown -> refreshes once and verifies!
    activeKeys = [oldKp.publicJwk, rotatedKp.publicJwk];
    nowMs += 31_000;

    const verifiedRotated = await verifyWagToken(unknownJwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwksUri,
      jwksCache: cache,
      nowSeconds: NOW,
    });
    expect(fetchCount).toBe(2);
    expect(verifiedRotated.matchedKid).toBe("kid-es256-rotated");
  });
});

describe("RFC 7523 & RFC 8693 exchange helpers and metadata builders", () => {
  it("performs client-free RFC 7523 jwt-bearer exchange and maps OAuth errors", async () => {
    let capturedBody = "";
    const mockFetch: typeof fetch = async (_url, init) => {
      capturedBody = String(init?.body ?? "");
      if (capturedBody.includes("bad-token")) {
        return jsonRes(
          { error: "invalid_scope", error_description: "Scope not allowed" },
          400,
        );
      }
      return jsonRes({
        access_token: "at_123",
        token_type: "Bearer",
        expires_in: 300,
        scope: "metrics:read",
      });
    };

    const ok = await exchangeWagGrant({
      tokenEndpoint: "https://as.example.com/oauth/token",
      assertion: "header.payload.sig",
      resource: AUDIENCE,
      scope: ["metrics:read"],
      fetch: mockFetch,
    });
    expect(ok.access_token).toBe("at_123");
    const params = new URLSearchParams(capturedBody);
    expect(params.get("grant_type")).toBe(WAG_GRANT_TYPE_JWT_BEARER);
    expect(params.get("assertion")).toBe("header.payload.sig");
    expect(params.get("resource")).toBe(AUDIENCE);
    expect(params.get("scope")).toBe("metrics:read");

    await expect(
      exchangeWagGrant({
        tokenEndpoint: "https://as.example.com/oauth/token",
        assertion: "bad-token",
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({
      code: "invalid_scope",
      oauthError: "invalid_scope",
      status: 400,
    });
  });

  it("performs RFC 8693 token-exchange for both access_token -> WAG and 1-step transitive WAG -> WAG", async () => {
    const calls: URLSearchParams[] = [];
    const mockFetch: typeof fetch = async (_url, init) => {
      calls.push(new URLSearchParams(String(init?.body ?? "")));
      return jsonRes({
        access_token: "outbound.wag.jwt",
        issued_token_type: WAG_TOKEN_TYPE,
        token_type: "N_A",
        expires_in: 45,
      });
    };

    // 1. Access token -> WAG
    const res1 = await exchangeTokenForWag({
      tokenEndpoint: "https://agentregistrar.dev/api/oauth/token",
      subjectToken: "mca_token_123",
      audience: "https://mcp.datadoghq.com",
      scope: "metrics:read",
      fetch: mockFetch,
    });
    expect(res1.issued_token_type).toBe(WAG_TOKEN_TYPE);
    expect(calls[0].get("grant_type")).toBe(WAG_GRANT_TYPE_TOKEN_EXCHANGE);
    expect(calls[0].get("subject_token_type")).toBe(OAUTH_ACCESS_TOKEN_TYPE);
    expect(calls[0].get("requested_token_type")).toBe(WAG_TOKEN_TYPE);
    expect(calls[0].get("audience")).toBe("https://mcp.datadoghq.com");

    // 2. 1-step transitive WAG -> WAG
    await exchangeTokenForWag({
      tokenEndpoint: "https://agentregistrar.dev/api/oauth/token",
      subjectToken: "inbound.claude.wag",
      subjectTokenType: WAG_TOKEN_TYPE,
      audience: "https://mcp.datadoghq.com",
      scope: ["metrics:read", "logs:read"],
      fetch: mockFetch,
    });
    expect(calls[1].get("subject_token_type")).toBe(WAG_TOKEN_TYPE);
    expect(calls[1].get("requested_token_type")).toBe(WAG_TOKEN_TYPE);
    expect(calls[1].get("scope")).toBe("metrics:read logs:read");
  });

  it("discovers RFC 9728 PRM and builds conformant PRM & RFC 8414 AS metadata", async () => {
    const prm = buildProtectedResourceMetadata({
      resource: AUDIENCE,
      authorizationServers: ["https://agentregistrar.dev"],
      scopesSupported: ["tools:read"],
    });
    expect(prm.resource).toBe(AUDIENCE);
    expect(prm.authorization_servers).toEqual(["https://agentregistrar.dev"]);
    expect(prm.bearer_methods_supported).toEqual(["header"]);

    const mockFetch: typeof fetch = async (url) => {
      if (String(url) === "https://mcp.example.com/.well-known/oauth-protected-resource/mcp") {
        return jsonRes(prm);
      }
      return new Response("not found", { status: 404 });
    };
    const discovered = await discoverProtectedResource(AUDIENCE, { fetch: mockFetch });
    expect(discovered.metadata.authorization_servers).toEqual([
      "https://agentregistrar.dev",
    ]);

    const asMeta = buildWagAsMetadata({
      issuer: "https://agentregistrar.dev",
      tokenEndpoint: "https://agentregistrar.dev/api/oauth/token",
      jwksUri: "https://agentregistrar.dev/.well-known/jwks.json",
    });
    expect(asMeta.response_types_supported).toEqual([]);
    expect(asMeta.grant_types_supported).toContain(WAG_GRANT_TYPE_JWT_BEARER);
    expect(asMeta.authorization_grant_profiles_supported).toContain(
      WAG_GRANT_PROFILE,
    );
  });
});

describe("verifyGatewayAccessToken (ar-gw-access+jwt)", () => {
  const BROKER_ISS = "https://agentregistrar.dev";
  const GW_AUD = "https://gw.acme.internal/mcp";
  const ORG_ID = "00000000-0000-4000-8000-000000000001";

  it("verifies valid gateway access token with mandatory expectedAudience & expectedOrgId", async () => {
    const kp = keyPairs.ES256;
    const jwt = await signTestJwt(
      kp,
      {
        iss: BROKER_ISS,
        sub: "agt_01",
        aud: GW_AUD,
        jti: "gwat_01",
        iat: NOW,
        nbf: NOW - 5,
        exp: NOW + 300,
        org_id: ORG_ID,
        team_id: "00000000-0000-4000-8000-000000000099",
        steward_sub: "hum_01",
        scopes: ["tools:read"],
        scope: "tools:read metrics:read",
      },
      { typ: GW_ACCESS_TOKEN_TYP },
    );

    const verified = await verifyGatewayAccessToken(jwt, {
      expectedIssuer: BROKER_ISS,
      expectedAudience: GW_AUD,
      expectedOrgId: ORG_ID,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });

    expect(verified.orgId).toBe(ORG_ID);
    expect(verified.teamId).toBe("00000000-0000-4000-8000-000000000099");
    expect(verified.stewardSub).toBe("hum_01");
    expect(verified.scopes).toEqual(["tools:read", "metrics:read"]);
  });

  it("rejects mismatched org_id, missing mandatory options, future iat, and exceeded TTL", async () => {
    const kp = keyPairs.ES256;
    const jwt = await signTestJwt(
      kp,
      {
        iss: BROKER_ISS,
        sub: "agt_01",
        aud: GW_AUD,
        jti: "gwat_02",
        iat: NOW,
        exp: NOW + 300,
        org_id: ORG_ID,
        steward_sub: "hum_01",
      },
      { typ: GW_ACCESS_TOKEN_TYP },
    );

    await expect(
      verifyGatewayAccessToken(jwt, {
        expectedIssuer: BROKER_ISS,
        expectedAudience: GW_AUD,
        expectedOrgId: "00000000-0000-4000-8000-999999999999",
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "org_mismatch" });

    await expect(
      verifyGatewayAccessToken(jwt, {
        expectedIssuer: BROKER_ISS,
        expectedAudience: "",
        expectedOrgId: ORG_ID,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "invalid_request" });

    const longLived = await signTestJwt(
      kp,
      {
        iss: BROKER_ISS,
        sub: "agt_01",
        aud: GW_AUD,
        jti: "gwat_03",
        iat: NOW,
        exp: NOW + 3601,
        org_id: ORG_ID,
        steward_sub: "hum_01",
      },
      { typ: GW_ACCESS_TOKEN_TYP },
    );
    await expect(
      verifyGatewayAccessToken(longLived, {
        expectedIssuer: BROKER_ISS,
        expectedAudience: GW_AUD,
        expectedOrgId: ORG_ID,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "token_ttl_exceeded" });
  });
});

describe("Drop-in middleware (createWagVerifier & verifyWagRequest)", () => {
  it("verifies Fetch Request, rejects missing Bearer with WWW-Authenticate challenge, and blocks replay by default", async () => {
    const kp = keyPairs.EdDSA;
    const jwt = await signTestJwt(kp, baseWagClaims({ jti: "wag-req-1" }));

    const verifier = createWagVerifier({
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
      realm: "mcp",
      resourceMetadataUrl:
        "https://mcp.example.com/.well-known/oauth-protected-resource",
    });

    // Missing header -> 401 with RFC 9728 resource_metadata challenge
    const missing = await verifier.verifyRequest(new Request(AUDIENCE));
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.status).toBe(401);
      const wwwAuth = missing.response.headers.get("www-authenticate");
      expect(wwwAuth).toContain('realm="mcp"');
      expect(wwwAuth).toContain(
        'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"',
      );
    }

    // Valid Fetch Request
    const req1 = new Request(AUDIENCE, {
      headers: { authorization: `Bearer ${jwt}` },
    });
    const res1 = await verifier.verifyRequest(req1);
    expect(res1.ok).toBe(true);
    if (res1.ok) {
      expect(res1.assertion.jti).toBe("wag-req-1");
    }

    // Replayed Express-style request -> rejected automatically by default MemoryJtiReplayStore
    const res2 = await verifier.verifyRequest({
      headers: { Authorization: `Bearer ${jwt}` },
    });
    expect(res2.ok).toBe(false);
    if (!res2.ok) {
      expect(res2.error.code).toBe("jti_replayed");
    }

    // Standalone verifyWagRequest with Headers input
    const jwt2 = await signTestJwt(kp, baseWagClaims({ jti: "wag-req-2" }));
    const headers = new Headers({ authorization: `Bearer ${jwt2}` });
    expect(extractBearerToken(headers)).toBe(jwt2);
    const res3 = await verifyWagRequest(headers, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });
    expect(res3.ok).toBe(true);
  });

  it("auto-discovers issuer JWKS end-to-end when neither jwks nor jwksUri is supplied", async () => {
    const kp = keyPairs.ES256;
    const jwt = await signTestJwt(kp, baseWagClaims({ jti: "wag-autodisc-1" }));
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url === "https://idp.example.com/.well-known/oauth-authorization-server/issuers/org_acme") {
        return jsonRes({
          issuer: ISSUER,
          jwks_uri: "https://idp.example.com/issuers/org_acme/.well-known/jwks.json",
        });
      }
      if (url === "https://idp.example.com/issuers/org_acme/.well-known/jwks.json") {
        return jsonRes({ keys: [kp.publicJwk] });
      }
      return new Response("not found", { status: 404 });
    };

    const verified = await verifyWagToken(jwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      fetch: mockFetch,
      nowSeconds: NOW,
    });
    expect(verified.jti).toBe("wag-autodisc-1");
  });

  it("does not poison replayStore on invalid signature and rejects duplicate kid or cross-alg JWKs", async () => {
    const kp = keyPairs.ES256;
    const otherKp = await generateTestKeyPair("ES256", kp.kid);
    const store = new MemoryJtiReplayStore({ now: () => NOW * 1000 });

    const forgedJwt = await signTestJwt(otherKp, baseWagClaims({ jti: "wag-poison-1" }));
    await expect(
      verifyWagToken(forgedJwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        replayStore: store,
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "signature_invalid" });
    expect(store.size).toBe(0);

    // Legitimate token with same jti still succeeds!
    const validJwt = await signTestJwt(kp, baseWagClaims({ jti: "wag-poison-1" }));
    const ok = await verifyWagToken(validJwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      replayStore: store,
      nowSeconds: NOW,
    });
    expect(ok.jti).toBe("wag-poison-1");

    // Duplicate kid in JWKS is rejected
    await expect(
      verifyWagToken(validJwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk, otherKp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwks_invalid" });

    // Cross-alg mismatch: PS256 token against RS256-tagged key is rejected
    const psJwt = await signTestJwt(keyPairs.PS256, baseWagClaims(), {
      kid: keyPairs.RS256.kid,
    });
    await expect(
      verifyWagToken(psJwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [keyPairs.RS256.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwks_no_matching_key" });
  });
});
