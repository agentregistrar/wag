/**
 * Structured error types and OAuth 2.0 / WAG §7 error code mapping.
 */

export type WagOAuthErrorCode =
  | "invalid_grant"
  | "invalid_request"
  | "invalid_scope"
  | "insufficient_scope"
  | "invalid_target"
  | "invalid_token"
  | "unsupported_grant_type"
  | "server_error"
  | "temporarily_unavailable";

export type WagErrorCode =
  | "invalid_grant"
  | "invalid_request"
  | "invalid_scope"
  | "insufficient_scope"
  | "invalid_target"
  | "invalid_token"
  | "unsupported_grant_type"
  | "jwt_malformed"
  | "jwt_header_invalid"
  | "jwt_alg_rejected"
  | "jwt_header_forbidden"
  | "jwt_typ_invalid"
  | "jwks_unavailable"
  | "jwks_invalid"
  | "jwks_no_matching_key"
  | "signature_invalid"
  | "claims_invalid"
  | "issuer_mismatch"
  | "audience_mismatch"
  | "token_expired"
  | "token_not_yet_valid"
  | "token_ttl_exceeded"
  | "jti_replayed"
  | "tenant_claim_mismatch"
  | "subject_prefix_mismatch"
  | "aud_tenant_mismatch"
  | "shared_issuer_unscoped"
  | "ambiguous_provider_registration"
  | "discovery_failed"
  | "issuer_metadata_mismatch"
  | "ssrf_blocked"
  | "response_too_large"
  | "exchange_failed";

export interface WagVerificationErrorOptions {
  oauthError?: WagOAuthErrorCode;
  status?: number;
  errorUri?: string;
  cause?: unknown;
}

function defaultOAuthError(code: WagErrorCode): WagOAuthErrorCode {
  switch (code) {
    case "invalid_request":
      return "invalid_request";
    case "invalid_scope":
      return "invalid_scope";
    case "insufficient_scope":
      return "insufficient_scope";
    case "invalid_target":
    case "audience_mismatch":
      return "invalid_target";
    case "invalid_token":
      return "invalid_token";
    case "unsupported_grant_type":
      return "unsupported_grant_type";
    case "jwks_unavailable":
    case "discovery_failed":
      return "temporarily_unavailable";
    case "exchange_failed":
      return "server_error";
    default:
      return "invalid_grant";
  }
}

function defaultHttpStatus(code: WagErrorCode): number {
  switch (code) {
    case "jwks_unavailable":
    case "discovery_failed":
      return 503;
    case "invalid_scope":
    case "insufficient_scope":
      return 403;
    case "invalid_request":
    case "invalid_target":
    case "unsupported_grant_type":
    case "ssrf_blocked":
    case "response_too_large":
    case "exchange_failed":
      return 400;
    default:
      return 401;
  }
}

export class WagVerificationError extends Error {
  readonly code: WagErrorCode;
  readonly oauthError: WagOAuthErrorCode;
  readonly status: number;
  readonly errorUri?: string;

  constructor(
    code: WagErrorCode,
    message: string,
    options: WagVerificationErrorOptions = {},
  ) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "WagVerificationError";
    this.code = code;
    this.oauthError = options.oauthError ?? defaultOAuthError(code);
    this.status = options.status ?? defaultHttpStatus(code);
    if (options.errorUri !== undefined) {
      this.errorUri = options.errorUri;
    }
  }

  /** Serializes into a standard OAuth 2.0 / WAG §7 JSON error response body. */
  toOAuthErrorBody(): {
    error: WagOAuthErrorCode;
    error_description: string;
    error_uri?: string;
  } {
    return {
      error: this.oauthError,
      error_description: this.message,
      ...(this.errorUri !== undefined ? { error_uri: this.errorUri } : {}),
    };
  }

  /**
   * Serializes into an RFC 6749 §5.2 / WAG §7 OAuth Token Endpoint `Response`.
   * Client and grant errors are returned with HTTP `400`, transient upstream
   * failures (`jwks_unavailable`, `discovery_failed`, `temporarily_unavailable`)
   * with HTTP `503`, and `server_error` with HTTP `5xx`.
   */
  toTokenEndpointResponse(extraHeaders?: Record<string, string>): Response {
    let status: number;
    if (
      this.code === "jwks_unavailable" ||
      this.code === "discovery_failed" ||
      this.oauthError === "temporarily_unavailable"
    ) {
      status = 503;
    } else if (this.oauthError === "server_error") {
      status = this.status >= 500 ? this.status : 500;
    } else {
      status = 400;
    }

    let tokenError: WagOAuthErrorCode = this.oauthError;
    if (tokenError === "insufficient_scope") {
      tokenError = "invalid_scope";
    } else if (tokenError === "invalid_token") {
      tokenError = "invalid_grant";
    }

    const body = {
      error: tokenError,
      error_description: this.message,
      ...(this.errorUri !== undefined ? { error_uri: this.errorUri } : {}),
    };

    return new Response(JSON.stringify(body), {
      status,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        pragma: "no-cache",
        ...(extraHeaders ?? {}),
      },
    });
  }
}

export function isWagVerificationError(
  value: unknown,
): value is WagVerificationError {
  return value instanceof WagVerificationError;
}
