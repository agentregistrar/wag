# Security Policy

## Supported Versions

Security updates are provided for the latest minor release line of `@agentregistrar/wag`:

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `0.1.x` | No — please upgrade to `0.2.x` |

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub Private Vulnerability Reporting:

- **Advisory URL:** <https://github.com/agentregistrar/wag/security/advisories/new>

Please do **not** open public GitHub issues for suspected security vulnerabilities. Include a clear description of the issue, affected version(s), reproduction steps or proof of concept, and potential impact. We aim to acknowledge reports within 48 hours and coordinate a fix and advisory before public disclosure.

## Security Design Invariants

`@agentregistrar/wag` enforces the following invariants by default across all verification, discovery, and token exchange paths:

1. **Asymmetric-only JWS verification (RFC 8725 / RFC 7515):**
   - Only `ES256`, `ES384`, `RS256`, `PS256`, and `EdDSA` are accepted via WebCrypto `crypto.subtle`.
   - `alg: "none"`, symmetric `HS*` algorithms, embedded key headers (`jwk`, `jku`, `x5u`, `x5c`), unsupported `crit` headers, and private key parameters in JWKS documents are strictly rejected.
   - Normalized `typ` is strictly enforced (`oauth-wag+jwt` for standard WAGs, `at+jwt` for RFC 9068 access tokens, and explicit opt-in `claude_tag` profile rules).
2. **Registration-scoped single-use `jti` replay protection:**
   - Verified WAG assertions require a bounded `jti` and are checked against a `JtiReplayStore` keyed by `(registrationId, jti)` to prevent replay attacks without cross-registration collisions.
3. **Mandatory shared-issuer tenant isolation:**
   - Known multi-tenant Workload Identity Providers (`KNOWN_SHARED_WAG_ISSUERS`) require explicit tenant claim binding (`tenantClaimName` / `tenantClaimValue` or `subjectPrefix`) so one tenant cannot impersonate another on the same issuer.
4. **Hardened discovery and JWKS fetching:**
   - Built-in SSRF checks reject non-HTTPS schemes (unless `allowInsecureLocalhost` is explicitly enabled), loopback, RFC 1918 private networks, link-local and cloud metadata addresses, CGNAT, 6to4, NAT64, and non-canonical/octal IP encodings.
   - HTTP redirects are disabled (`redirect: "manual"`), response bodies are capped at 256 KiB (`DEFAULT_MAX_RESPONSE_BYTES`), requests are time-bounded, `kid`-miss JWKS refreshes are rate-limited by a cooldown, and concurrent JWKS fetches are single-flight coalesced.
   - Issuer metadata discovery verifies exact `metadata.issuer` matching per RFC 8414 §3.3.
