/**
 * Runtime-neutral URL validation, SSRF protection, and bounded JSON response
 * reading. Uses zero `node:*` imports.
 */

import { DEFAULT_MAX_RESPONSE_BYTES } from "./constants.js";
import { WagVerificationError, type WagErrorCode } from "./errors.js";

const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });

export interface SafeUrlOptions {
  /**
   * Explicitly permits `http://localhost`, `http://127.0.0.1`, and
   * `http://[::1]` (plus `https://` to those loopback hosts) for local
   * development and testing. Defaults to `false`.
   */
  allowInsecureLocalhost?: boolean;
}

function stripBrackets(hostname: string): string {
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

function parseIpv4Octets(host: string): [number, number, number, number] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return null;
  for (let i = 1; i <= 4; i += 1) {
    const seg = match[i];
    if (seg.length > 1 && seg.startsWith("0")) return null;
  }
  const a = Number(match[1]);
  const b = Number(match[2]);
  const c = Number(match[3]);
  const d = Number(match[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return null;
  return [a, b, c, d];
}

function isPrivateOrReservedIpv4Octets(
  octets: [number, number, number, number],
): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 ("this network")
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local & cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol)
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
  return false;
}

function parseIpv6Groups(raw: string): number[] | null {
  // Strip optional RFC 6874 zone index (`%eth0` or `%25eth0`)
  const percentIdx = raw.indexOf("%");
  const addr = (percentIdx >= 0 ? raw.slice(0, percentIdx) : raw).toLowerCase();
  if (!addr.includes(":")) return null;

  // Handle dotted-quad IPv4 suffix (e.g. `::ffff:127.0.0.1`)
  let normalized = addr;
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4Octets(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    normalized = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = normalized.split("::");
  if (parts.length > 2) return null;

  const left = parts[0] === "" ? [] : parts[0].split(":");
  const right = parts.length === 2 && parts[1] !== "" ? parts[1].split(":") : [];

  const parseSegment = (seg: string): number | null => {
    if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
    return Number.parseInt(seg, 16);
  };

  const leftNums: number[] = [];
  for (const s of left) {
    const n = parseSegment(s);
    if (n === null) return null;
    leftNums.push(n);
  }

  const rightNums: number[] = [];
  for (const s of right) {
    const n = parseSegment(s);
    if (n === null) return null;
    rightNums.push(n);
  }

  if (parts.length === 1) {
    return leftNums.length === 8 ? leftNums : null;
  }

  const missing = 8 - leftNums.length - rightNums.length;
  if (missing < 1) return null;
  return [...leftNums, ...new Array<number>(missing).fill(0), ...rightNums];
}

function embeddedIpv4Octets(
  hi: number,
  lo: number,
): [number, number, number, number] {
  return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
}

function isPrivateOrReservedIpv6Groups(groups: number[]): boolean {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;

  // ::/96 (unspecified ::, loopback ::1, and deprecated IPv4-compatible ::w.x.y.z)
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0
  ) {
    return true;
  }

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0xffff
  ) {
    return isPrivateOrReservedIpv4Octets(embeddedIpv4Octets(g6, g7));
  }

  // ::ffff:0:0:0/96 (SIIT IPv4-translated)
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0xffff &&
    g5 === 0
  ) {
    return isPrivateOrReservedIpv4Octets(embeddedIpv4Octets(g6, g7));
  }

  // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64 / IPv4-embedded)
  if (g0 === 0x0064 && g1 === 0xff9b) {
    if (g2 === 0x0001) return true;
    if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return isPrivateOrReservedIpv4Octets(embeddedIpv4Octets(g6, g7));
    }
  }

  // 2002::/16 (6to4 IPv4-embedded)
  if (g0 === 0x2002) {
    return isPrivateOrReservedIpv4Octets(embeddedIpv4Octets(g1, g2));
  }

  // 100::/64 (discard-only)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;

  // 2001:0000::/32 (Teredo) and 2001:0002::/48 (benchmarking)
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0) return true;

  // 2001:db8::/32 (documentation)
  if (g0 === 0x2001 && g1 === 0x0db8) return true;

  // fc00::/7 (Unique Local Addresses — includes AWS/cloud fd00:ec2::254 metadata)
  if ((g0 & 0xfe00) === 0xfc00) return true;

  // fe80::/10 (Link-local)
  if ((g0 & 0xffc0) === 0xfe80) return true;

  // ff00::/8 (Multicast)
  if ((g0 & 0xff00) === 0xff00) return true;

  return false;
}

/**
 * Returns `true` if `ip` is a loopback, RFC 1918 private, CGNAT, link-local,
 * cloud metadata, multicast, or reserved IPv4/IPv6 literal.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const unbracketed = stripBrackets(ip.trim());
  const v4 = parseIpv4Octets(unbracketed);
  if (v4) {
    return isPrivateOrReservedIpv4Octets(v4);
  }
  const v6 = parseIpv6Groups(unbracketed);
  if (v6) {
    return isPrivateOrReservedIpv6Groups(v6);
  }
  if (unbracketed.length > 0) {
    try {
      const parsed = new URL(`http://${unbracketed}`);
      const canonicalV4 = parseIpv4Octets(parsed.hostname);
      if (canonicalV4) {
        return isPrivateOrReservedIpv4Octets(canonicalV4);
      }
    } catch {
      // Not a valid host literal
    }
  }
  return false;
}

function isExplicitLocalhostHost(hostname: string): boolean {
  const normalized = stripBrackets(hostname.toLowerCase()).replace(/\.$/, "");
  return (
    normalized === "localhost" ||
    normalized === "127.0.0.1" ||
    normalized === "::1"
  );
}

function isBlockedHostname(hostname: string): boolean {
  const normalized = stripBrackets(hostname.toLowerCase()).replace(/\.$/, "");
  if (normalized.length === 0) return true;
  if (
    normalized === "localhost" ||
    normalized.endsWith(".localhost") ||
    normalized.endsWith(".local") ||
    normalized.endsWith(".internal") ||
    normalized === "metadata.google.internal" ||
    normalized === "metadata.goog"
  ) {
    return true;
  }
  // Numeric-only integer/hex/octal IPv4 obfuscations that slipped past parsing
  if (/^(0x[0-9a-f]+|\d+)$/i.test(normalized)) {
    return true;
  }
  return isPrivateOrReservedIp(normalized);
}

/**
 * Validates that `rawUrl` is safe to fetch without SSRF:
 * - Enforces `https:` scheme (unless `allowInsecureLocalhost` is `true` and
 *   hostname is explicitly `localhost`, `127.0.0.1`, or `[::1]`)
 * - Rejects embedded credentials (`user:pass@host`)
 * - Blocks loopback, RFC 1918, link-local, cloud metadata (`169.254.169.254`,
 *   `fd00:ec2::254`, `metadata.google.internal`), IPv4-mapped IPv6, and
 *   `.local` / `.internal` hostnames.
 */
export function assertSafeUrl(
  rawUrl: string,
  options: SafeUrlOptions = {},
): URL {
  if (typeof rawUrl !== "string") {
    throw new WagVerificationError("ssrf_blocked", "URL must be a string");
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed)) {
    throw new WagVerificationError("ssrf_blocked", "URL must not be empty or contain whitespace");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new WagVerificationError("ssrf_blocked", "Invalid URL");
  }

  if (parsed.username || parsed.password) {
    throw new WagVerificationError(
      "ssrf_blocked",
      "URL must not contain embedded credentials",
    );
  }

  const allowLocal = options.allowInsecureLocalhost === true;
  const isLocal = isExplicitLocalhostHost(parsed.hostname);

  if (parsed.protocol === "http:") {
    if (!(allowLocal && isLocal)) {
      throw new WagVerificationError(
        "ssrf_blocked",
        "Insecure http:// URLs are blocked unless allowInsecureLocalhost is enabled for localhost",
      );
    }
    return parsed;
  }

  if (parsed.protocol !== "https:") {
    throw new WagVerificationError(
      "ssrf_blocked",
      `Unsupported URL scheme "${parsed.protocol}": only https: is permitted`,
    );
  }

  if (isLocal && allowLocal) {
    return parsed;
  }

  if (isBlockedHostname(parsed.hostname)) {
    throw new WagVerificationError(
      "ssrf_blocked",
      `Blocked private, loopback, or metadata host "${parsed.hostname}"`,
    );
  }

  return parsed;
}

/**
 * Normalizes and SSRF-validates a WAG issuer URL:
 * - Enforces HTTPS (or explicit localhost when `allowInsecureLocalhost: true`)
 * - Rejects credentials, query strings, and fragments
 * - Lowercases scheme + origin and strips trailing slashes
 */
export function normalizeIssuerUrl(
  issuerUrl: string,
  options: SafeUrlOptions = {},
): string {
  const parsed = assertSafeUrl(issuerUrl, options);
  if (parsed.search || parsed.hash) {
    throw new WagVerificationError(
      "ssrf_blocked",
      "Issuer URL must not contain query or fragment components",
    );
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}`;
}

/**
 * Validates an OAuth / WAG issuer identifier (`iss`) for HTTPS and SSRF safety
 * while preserving its exact string form (including path and trailing slash)
 * for RFC 7523 §3 / WAG §6.1 Simple String Comparison.
 */
export function assertValidIssuerIdentifier(
  issuerUrl: string,
  options: SafeUrlOptions = {},
): string {
  const parsed = assertSafeUrl(issuerUrl, options);
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new WagVerificationError(
      "claims_invalid",
      "Issuer identifier must not contain query or fragment components",
    );
  }
  return issuerUrl.trim();
}

/**
 * Reads a `Response` body as UTF-8 JSON with a strict byte cap on both
 * `Content-Length` and the actual streamed bytes.
 */
export async function readBoundedJsonResponse(
  response: Response,
  options: {
    maxBytes?: number;
    unavailableCode?: WagErrorCode;
    invalidCode?: WagErrorCode;
  } = {},
): Promise<unknown> {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const unavailableCode = options.unavailableCode ?? "jwks_unavailable";
  const invalidCode = options.invalidCode ?? "jwks_invalid";

  const contentLength = response.headers.get("content-length");
  if (
    contentLength !== null &&
    /^\d+$/.test(contentLength.trim()) &&
    Number(contentLength.trim()) > maxBytes
  ) {
    throw new WagVerificationError(
      "response_too_large",
      `Response exceeds ${maxBytes} byte limit`,
    );
  }

  let bytes: Uint8Array;
  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new WagVerificationError(
              "response_too_large",
              `Response exceeds ${maxBytes} byte limit`,
            );
          }
          chunks.push(value);
        }
      }
    } catch (error) {
      if (error instanceof WagVerificationError) throw error;
      throw new WagVerificationError(
        unavailableCode,
        "Failed to read response body",
        { cause: error },
      );
    } finally {
      reader.releaseLock();
    }

    bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    let buffer: ArrayBuffer;
    try {
      buffer = await response.arrayBuffer();
    } catch (error) {
      throw new WagVerificationError(
        unavailableCode,
        "Failed to read response body",
        { cause: error },
      );
    }
    if (buffer.byteLength > maxBytes) {
      throw new WagVerificationError(
        "response_too_large",
        `Response exceeds ${maxBytes} byte limit`,
      );
    }
    bytes = new Uint8Array(buffer);
  }

  let text: string;
  try {
    text = utf8DecoderFatal.decode(bytes);
  } catch (error) {
    throw new WagVerificationError(
      invalidCode,
      "Response body is not valid UTF-8",
      { cause: error },
    );
  }

  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    throw new WagVerificationError(
      invalidCode,
      "Response body is not valid JSON",
      { cause: error },
    );
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
