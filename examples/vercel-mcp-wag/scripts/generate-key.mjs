#!/usr/bin/env node
/**
 * Generates an ES256 (P-256) Private JWK for AS_SIGNING_PRIVATE_JWK using pure WebCrypto.
 * Usage:
 *   pnpm keygen
 *   pnpm keygen | vercel env add AS_SIGNING_PRIVATE_JWK production
 */

const keyPair = await crypto.subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" },
  true,
  ["sign", "verify"],
);

const privateJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
const randomBytes = new Uint8Array(6);
crypto.getRandomValues(randomBytes);
const suffix = Array.from(randomBytes, (b) => b.toString(16).padStart(2, "0")).join("");

const jwk = {
  ...privateJwk,
  alg: "ES256",
  use: "sig",
  kid: `as-${suffix}`,
};

console.log(JSON.stringify(jwk));
