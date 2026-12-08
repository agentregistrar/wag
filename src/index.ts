/**
 * `@agentregistrar/wag` — Zero-dependency, pure WebCrypto TypeScript SDK for
 * OAuth Workload Authorization Grant (WAG): signing, verification, token
 * endpoint handling, discovery, JWKS caching, replay protection, and token exchange.
 */

export {
  ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
  ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  DEFAULT_FETCH_TIMEOUT_MS,
  DEFAULT_JWKS_KID_MISS_COOLDOWN_MS,
  DEFAULT_JWKS_TTL_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_TOKEN_REQUEST_BYTES,
  FORBIDDEN_HEADER_PARAMS,
  JWT_BEARER_GRANT_TYPE,
  KNOWN_SHARED_WAG_ISSUERS,
  MAX_JTI_LENGTH,
  OAUTH_ACCESS_TOKEN_TYPE,
  OAUTH_JWT_ACCESS_TOKEN_TYP,
  SUPPORTED_WAG_ALGS,
  TOKEN_EXCHANGE_GRANT_TYPE,
  WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  WAG_DEFAULT_MAX_TTL_SECONDS,
  WAG_GRANT_PROFILE,
  WAG_GRANT_TYPE_JWT_BEARER,
  WAG_GRANT_TYPE_TOKEN_EXCHANGE,
  WAG_MAX_NICKNAME_LENGTH,
  WAG_TOKEN_TYPE,
  WAG_TYP,
} from "./constants.js";

export {
  WagVerificationError,
  isWagVerificationError,
  type WagErrorCode,
  type WagOAuthErrorCode,
  type WagVerificationErrorOptions,
} from "./errors.js";

export type {
  AccessTokenActorClaim,
  AccessTokenClaims,
  JtiReplayStore,
  JwksDocument,
  JwksInput,
  PrivateJwk,
  ProtectedResourceMetadata,
  PublicJwk,
  SupportedWagAlg,
  VerifiedAccessToken,
  VerifiedWagAssertion,
  WagAudience,
  WagClaims,
  WagHeader,
  WagIssuerMetadata,
  WagIssuerProfile,
  WagProviderRegistration,
} from "./types.js";

export {
  assertSafeUrl,
  assertValidIssuerIdentifier,
  isPrivateOrReservedIp,
  normalizeIssuerUrl,
  type SafeUrlOptions,
} from "./ssrf.js";

export {
  base64urlDecode,
  base64urlEncode,
  decodeCompactJws,
  extractPublicJwks,
  isJwkCompatibleWithAlg,
  isPublicWagJwk,
  isSupportedWagAlg,
  normalizeJwtTyp,
  verifyJwsSignature,
  type DecodedCompactJws,
} from "./jws.js";

export {
  exportPublicJwk,
  generateWagKeyPair,
  signAccessToken,
  signCompactJws,
  signWagToken,
  type GeneratedWagKeyPair,
  type SignAccessTokenOptions,
  type SignCompactJwsOptions,
  type SignWagTokenOptions,
} from "./sign.js";

export {
  MemoryJtiReplayStore,
  type MemoryJtiReplayStoreOptions,
} from "./replay.js";

export {
  JwksCache,
  buildDiscoveryUrls,
  buildProtectedResourceMetadata,
  buildWagAsMetadata,
  discoverProtectedResource,
  discoverWagIssuer,
  type BuildProtectedResourceMetadataOptions,
  type BuildWagAsMetadataOptions,
  type DiscoverProtectedResourceResult,
  type DiscoverWagIssuerResult,
  type DiscoveryOptions,
  type JwksCacheOptions,
} from "./discovery.js";

export {
  verifyAccessToken,
  verifyWagToken,
  type VerifyAccessTokenOptions,
  type VerifyWagTokenOptions,
} from "./verify.js";

export {
  createWagTokenEndpoint,
  handleWagTokenRequest,
  parseWagTokenRequest,
  type IssuedOAuthAccessToken,
  type ParsedWagTokenRequest,
  type WagTokenEndpoint,
  type WagTokenEndpointAccessTokenSigner,
  type WagTokenEndpointConfig,
  type WagTokenIssuanceContext,
} from "./token-endpoint.js";

export {
  exchangeTokenForWag,
  exchangeWagGrant,
  type ExchangeTokenForWagOptions,
  type ExchangeWagGrantOptions,
  type WagTokenResponse,
} from "./exchange.js";

export {
  createAccessTokenVerifier,
  createWagVerifier,
  extractBearerToken,
  verifyAccessTokenRequest,
  verifyWagRequest,
  type AccessTokenRequestVerificationResult,
  type AccessTokenVerifier,
  type AccessTokenVerifierConfig,
  type WagRequestInput,
  type WagRequestVerificationResult,
  type WagVerifier,
  type WagVerifierConfig,
} from "./middleware.js";
