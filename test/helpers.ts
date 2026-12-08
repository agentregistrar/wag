import { base64urlEncode, type PublicJwk, type SupportedWagAlg } from "../src/index.js";

const utf8 = new TextEncoder();

export interface TestKeyPair {
  alg: SupportedWagAlg;
  kid: string;
  publicJwk: PublicJwk;
  privateKey: CryptoKey;
  privateJwk: JsonWebKey & { kid?: string; alg?: string; use?: string };
}

export async function generateTestKeyPair(
  alg: SupportedWagAlg,
  kid: string,
): Promise<TestKeyPair> {
  let pair: CryptoKeyPair;
  switch (alg) {
    case "ES256":
      pair = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      );
      break;
    case "ES384":
      pair = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-384" },
        true,
        ["sign", "verify"],
      );
      break;
    case "RS256":
      pair = await crypto.subtle.generateKey(
        {
          name: "RSASSA-PKCS1-v1_5",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["sign", "verify"],
      );
      break;
    case "PS256":
      pair = await crypto.subtle.generateKey(
        {
          name: "RSA-PSS",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["sign", "verify"],
      );
      break;
    case "EdDSA":
      pair = (await crypto.subtle.generateKey(
        { name: "Ed25519" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      break;
  }

  const rawPub = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const rawPriv = await crypto.subtle.exportKey("jwk", pair.privateKey);

  const publicJwk: PublicJwk = {
    ...(rawPub as PublicJwk),
    kid,
    alg,
    use: "sig",
  };
  delete publicJwk.key_ops;
  delete publicJwk.ext;

  return {
    alg,
    kid,
    publicJwk,
    privateKey: pair.privateKey,
    privateJwk: { ...rawPriv, kid, alg, use: "sig" },
  };
}

export async function signTestJwt(
  keyPair: TestKeyPair,
  payload: Record<string, unknown>,
  headerOverrides: Record<string, unknown> = {},
): Promise<string> {
  const header: Record<string, unknown> = {
    alg: keyPair.alg,
    typ: "oauth-wag+jwt",
    kid: keyPair.kid,
    ...headerOverrides,
  };
  for (const [k, v] of Object.entries(header)) {
    if (v === undefined) delete header[k];
  }

  const encodedHeader = base64urlEncode(utf8.encode(JSON.stringify(header)));
  const encodedPayload = base64urlEncode(utf8.encode(JSON.stringify(payload)));
  const signingInput = utf8.encode(`${encodedHeader}.${encodedPayload}`);

  let sigBuf: ArrayBuffer;
  switch (keyPair.alg) {
    case "ES256":
      sigBuf = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        keyPair.privateKey,
        signingInput,
      );
      break;
    case "ES384":
      sigBuf = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-384" },
        keyPair.privateKey,
        signingInput,
      );
      break;
    case "RS256":
      sigBuf = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        keyPair.privateKey,
        signingInput,
      );
      break;
    case "PS256":
      sigBuf = await crypto.subtle.sign(
        { name: "RSA-PSS", saltLength: 32 },
        keyPair.privateKey,
        signingInput,
      );
      break;
    case "EdDSA":
      sigBuf = await crypto.subtle.sign(
        "Ed25519",
        keyPair.privateKey,
        signingInput,
      );
      break;
  }

  return `${encodedHeader}.${encodedPayload}.${base64urlEncode(new Uint8Array(sigBuf))}`;
}

export async function signHs256Jwt(
  secret: string,
  payload: Record<string, unknown>,
  headerOverrides: Record<string, unknown> = {},
): Promise<string> {
  const header = { alg: "HS256", typ: "oauth-wag+jwt", ...headerOverrides };
  const encodedHeader = base64urlEncode(utf8.encode(JSON.stringify(header)));
  const encodedPayload = base64urlEncode(utf8.encode(JSON.stringify(payload)));
  const signingInput = utf8.encode(`${encodedHeader}.${encodedPayload}`);
  const key = await crypto.subtle.importKey(
    "raw",
    utf8.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, signingInput);
  return `${encodedHeader}.${encodedPayload}.${base64urlEncode(new Uint8Array(sig))}`;
}
