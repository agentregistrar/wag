/**
 * `@agentregistrar/wag` — Zero-dependency, pure WebCrypto Workload Authorization
 * Grant (WAG) verification, discovery, JWKS caching, replay protection, and
 * OAuth 2.0 exchange helpers.
 */

export {
  CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS,
  DEFAULT_FETCH_TIMEOUT_MS,
  DEFAULT_JWKS_KID_MISS_COOLDOWN_MS,
  DEFAULT_JWKS_TTL_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  FORBIDDEN_HEADER_PARAMS,
  GW_ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
  GW_ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  GW_ACCESS_TOKEN_TYP,
  JWT_BEARER_GRANT_TYPE,
  KNOWN_SHARED_WAG_ISSUERS,
  MAX_JTI_LENGTH,
  OAUTH_ACCESS_TOKEN_TYPE,
  SUPPORTED_WAG_ALGS,
  TOKEN_EXCHANGE_GRANT_TYPE,
  WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  WAG_DEFAULT_MAX_TTL_SECONDS,
  WAG_GRANT_PROFILE,
  WAG_GRANT_TYPE_JWT_BEARER,
  WAG_GRANT_TYPE_TOKEN_EXCHANGE,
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
  GatewayAccessTokenClaims,
  JtiReplayStore,
  JwksDocument,
  JwksInput,
  ProtectedResourceMetadata,
  PublicJwk,
  SupportedWagAlg,
  VerifiedGatewayAccessToken,
  VerifiedWagAssertion,
  WagAudience,
  WagClaims,
  WagHeader,
  WagIssuerMetadata,
  WagIssuerProfile,
} from "./types.js";

export {
  assertSafeUrl,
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
  verifyGatewayAccessToken,
  verifyWagToken,
  type VerifyGatewayAccessTokenOptions,
  type VerifyWagTokenOptions,
} from "./verify.js";

export {
  exchangeTokenForWag,
  exchangeWagGrant,
  type ExchangeTokenForWagOptions,
  type ExchangeWagGrantOptions,
  type WagTokenResponse,
} from "./exchange.js";

export {
  createWagVerifier,
  extractBearerToken,
  verifyWagRequest,
  type WagRequestInput,
  type WagRequestVerificationResult,
  type WagVerifier,
  type WagVerifierConfig,
} from "./middleware.js";
